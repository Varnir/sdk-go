package varnir

// The one place a transaction's status is turned into words, ported from the
// reference's payout-status.ts, so a payout never reads "Confirmed" in one
// client and "Failed" in another.
//
// Two separate ideas, deliberately not merged: the row's Status says whether
// the LEDGER transaction committed; a withdrawal's Outcome
// (Varnir.ConfirmWithdraw's record) says what happened to the L1 payout. A
// failed outcome is always refunded in full on the ledger, so it reads
// "Failed — refunded", never "Confirmed".

// FailedRefundedLabel is the label of every refunded payout.
const FailedRefundedLabel = "Failed — refunded"

// AwaitingRefundLabel is the label of a payout the network refused, waiting out its refund delay.
const AwaitingRefundLabel = "Awaiting refund"

const payoutRefused = "The network refused this send to the recipient address (for example, a contract that does not accept coin sends)"

// PayoutStatusInput describes one row. Empty fields are absent.
type PayoutStatusInput struct {
	// Status is "pending", "confirmed" or "failed".
	Status string
	// Outcome is a withdrawal's recorded outcome: "sent", "failed-on-chain"
	// or "failed-before-inclusion".
	Outcome string
	// Kind "withdrawal" makes a bare failed read "Failed — refunded".
	Kind string
	// Hold is the new-recipient hold's state, when the payment was held.
	Hold string
	// RefundAt is set when the network refused the payout at the gas
	// estimate: when it is refunded, as the reader should see it.
	RefundAt string
}

// PayoutStatusView is what to show for a row.
type PayoutStatusView struct {
	// Tone is "pending", "confirmed", "failed", "held" or "cancelled".
	Tone string `json:"tone"`
	// Label is the headline badge text.
	Label string `json:"label"`
	// Detail is one plain sentence for a detail page, or nil when the label
	// says it all.
	Detail *string `json:"detail"`
	// Final means nothing about it will change any more (stop polling).
	Final bool `json:"final"`
}

func payoutView(tone, label, detail string, final bool) PayoutStatusView {
	v := PayoutStatusView{Tone: tone, Label: label, Final: final}
	if detail != "" {
		v.Detail = &detail
	}
	return v
}

// PayoutStatus turns a row's status, outcome, kind and hold into words.
func PayoutStatus(input PayoutStatusInput) PayoutStatusView {
	switch input.Hold {
	case HoldStateHeld:
		return payoutView("held", "Held", "The first payment to a new recipient waits 24 hours. Nothing has been sent yet.", false)
	case HoldStateCancelled:
		return payoutView("cancelled", "Cancelled", "Cancelled while held. Nothing was sent.", true)
	}
	if input.RefundAt != "" {
		switch {
		case input.Outcome == "failed-on-chain" || input.Outcome == "failed-before-inclusion" || input.Status == "failed":
			return payoutView("failed", FailedRefundedLabel,
				payoutRefused+", so the full amount was refunded to your balance and Varnir covered any network fee. Recorded on the ledger.", true)
		case input.Status == "confirmed" || input.Outcome == "sent":
			return payoutView("confirmed", "Confirmed", "", true)
		}
		return payoutView("held", AwaitingRefundLabel,
			payoutRefused+". Varnir keeps re-checking it; if it is still refused at "+input.RefundAt+", the full amount is refunded to your balance automatically.", false)
	}
	switch input.Outcome {
	case "failed-on-chain":
		return payoutView("failed", FailedRefundedLabel,
			"The payout was included on chain but failed. The full amount was refunded to your balance and Varnir covered the network fee. Recorded on the ledger.", true)
	case "failed-before-inclusion":
		return payoutView("failed", FailedRefundedLabel,
			"The payout never made it into a block (cancelled or expired). The full amount was refunded to your balance. Recorded on the ledger.", true)
	}
	if input.Status == "failed" {
		if input.Kind == "withdrawal" {
			return payoutView("failed", FailedRefundedLabel, "The payout failed and the full amount was refunded.", true)
		}
		return payoutView("failed", "Failed", "", true)
	}
	if input.Status == "confirmed" || input.Outcome == "sent" {
		return payoutView("confirmed", "Confirmed", "", true)
	}
	return payoutView("pending", "Pending", "", false)
}
