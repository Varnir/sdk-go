package varnir

import (
	"fmt"
	"strings"

	al "github.com/activeledger/SDK-Golang/v2"
)

// Plan-limit refusals, ported from @varnir/plan-limits (parsePlanLimit and
// planLimitMessage). Every gate answers an off-ledger plan cap with the same
// body, and every client rebuilds the same neutral sentence from it - no
// prices, no upgrade wording - whatever words the server sent.

// PlanLimitRefusal is a plan cap that refused a create.
type PlanLimitRefusal struct {
	Code string `json:"code"`
	// Limit is standardWallets, advancedWallets, pendingInvoices, openOrders
	// or csvExport.
	Limit  string `json:"limit"`
	PlanID string `json:"planId"`
	// PlanName is the plan's display name ("Free", "Acme Desk Pro").
	PlanName string `json:"planName"`
	// Count is how many the identity already has.
	Count float64 `json:"count"`
	Cap   float64 `json:"cap"`
	// Network is set for a per-network wallet cap.
	Network string `json:"network,omitempty"`
	// Stale: the plan could not be read, so Free's limits were applied.
	Stale bool `json:"stale,omitempty"`
	// Over: the account is already past this wallet cap, not at it.
	Over bool `json:"over,omitempty"`
	// Error is the neutral sentence, safe to show anywhere.
	Error string `json:"error"`
}

var planNames = map[string]string{
	"free":       "Free",
	"lite":       "Lite",
	"hobbyist":   "Hobbyist",
	"trader":     "Trader",
	"enterprise": "Enterprise",
}

var planLimitNames = map[string]bool{
	"standardWallets": true, "advancedWallets": true, "pendingInvoices": true, "openOrders": true, "csvExport": true,
}

// ParsePlanLimit reads a plan_limit refusal out of any decoded response
// body, or nil when it is not one. The sentence is rebuilt locally
// (PlanLimitMessage), never taken from the server.
func ParsePlanLimit(body any) *PlanLimitRefusal {
	b, ok := body.(map[string]any)
	if !ok || b["code"] != "plan_limit" {
		return nil
	}
	limit, _ := b["limit"].(string)
	planID, _ := b["planId"].(string)
	count, okCount := b["count"].(float64)
	limitCap, okCap := b["cap"].(float64)
	if !planLimitNames[limit] || planID == "" || !okCount || !okCap {
		return nil
	}
	r := &PlanLimitRefusal{Code: "plan_limit", Limit: limit, PlanID: planID, Count: count, Cap: limitCap}
	if name, _ := b["planName"].(string); name != "" {
		r.PlanName = truncateUTF16(name, 60)
	} else if builtIn, ok := planNames[planID]; ok {
		r.PlanName = builtIn
	} else {
		r.PlanName = "current"
	}
	if network, _ := b["network"].(string); network != "" {
		r.Network = network
	}
	r.Stale = b["stale"] == true
	r.Over = b["over"] == true
	r.Error = PlanLimitMessage(*r)
	return r
}

// PlanLimitMessage is the plain sentence for a refusal: it names the limit
// and the count, never a price or a plan to buy.
func PlanLimitMessage(r PlanLimitRefusal) string {
	if r.Stale {
		return "This account's plan couldn't be checked just now, so the Free plan's limits were applied. Try again shortly."
	}
	plan := fmt.Sprintf("The %s plan", r.PlanName)
	where := ""
	if r.Network != "" {
		where = " on " + strings.ToUpper(r.Network)
	}
	count := jsNumber(r.Count)
	if r.Over && (r.Limit == "standardWallets" || r.Limit == "advancedWallets") {
		kind := "Advanced"
		if r.Limit == "standardWallets" {
			kind = "Standard"
		}
		return fmt.Sprintf("%s allows %s%s, and this account has %s. New wallets, invoices and orders are paused while it has more than that. Deposits and withdrawals keep working.",
			plan, plural(r.Cap, kind+" wallet", kind+" wallets"), where, count)
	}
	switch r.Limit {
	case "pendingInvoices":
		return fmt.Sprintf("%s allows %s, and this account has %s. An invoice stops counting once it is paid, cancelled or expired.",
			plan, plural(r.Cap, "pending invoice", "pending invoices"), count)
	case "openOrders":
		return fmt.Sprintf("%s allows %s on the book, and this account has %s. Cancel one, or wait for one to fill or expire.",
			plan, plural(r.Cap, "open order", "open orders"), count)
	case "standardWallets":
		return fmt.Sprintf("%s allows %s%s, and this account has %s.", plan, plural(r.Cap, "Standard wallet", "Standard wallets"), where, count)
	case "advancedWallets":
		if r.Cap == 0 {
			return fmt.Sprintf("Advanced (MPC-TSS) wallets are not included in the %s plan.", r.PlanName)
		}
		return fmt.Sprintf("%s allows %s%s, and this account has %s.", plan, plural(r.Cap, "Advanced wallet", "Advanced wallets"), where, count)
	case "csvExport":
		return fmt.Sprintf("CSV export is not included in the %s plan.", r.PlanName)
	}
	return ""
}

func plural(n float64, one, many string) string {
	if n == 1 {
		return jsNumber(n) + " " + one
	}
	return jsNumber(n) + " " + many
}

// jsNumber renders a number the way a JavaScript template literal does.
func jsNumber(n float64) string { return al.JSNumber(n) }

// truncateUTF16 is String.prototype.slice(0, n): n UTF-16 code units.
func truncateUTF16(s string, n int) string {
	units := 0
	for i, r := range s {
		size := 1
		if r > 0xffff {
			size = 2
		}
		if units+size > n {
			return s[:i]
		}
		units += size
	}
	return s
}
