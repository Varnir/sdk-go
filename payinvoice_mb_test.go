package varnir

// M-B: with tag-free fees on, a member's tagged invoice payment is held, not
// refused (the held-fee decision for policy members;
// the TypeScript SDK first). Against the invoice world's mock ledger, which serves
// the switch as Varnir.CryptoTransfer's `<id>:data` document.

import (
	"strings"
	"testing"
)

// setTagFree serves the switch on (or removes it, which reads off).
func (w *invoiceWorld) setTagFree(on bool) {
	id := w.client.TransferContract + ":data"
	if !on {
		delete(w.streams, id)
		return
	}
	w.streams[id] = map[string]any{"data": map[string]any{"tenantFeeFromIdentity": map[string]any{"enabled": true}}}
}

// switchReads is how many times the switch was read from the nodes.
func (w *invoiceWorld) switchReads() int {
	n := 0
	for _, id := range w.reads {
		if id == w.client.TransferContract+":data" {
			n++
		}
	}
	return n
}

func mbRefused(t *testing.T, w *invoiceWorld, code ErrorCode, text string) {
	t.Helper()
	_, err := w.pay()
	e := wantCodeOf(t, err, code)
	if !strings.Contains(e.Message, text) {
		t.Fatalf("message = %q, want it to contain %q", e.Message, text)
	}
	if len(w.sent) != 0 {
		t.Fatal("something was signed")
	}
}

func TestMBAPolicyKeyPaysTaggedWithTheSwitchOnAndIsRefusedOff(t *testing.T) {
	w := tenancyWorld(t)
	w.makeMember(tenInvoiceTenant, nil)
	w.setKey(0, map[string]any{"rules": map[string]any{}})
	mbRefused(t, w, ErrValidation, "spending policy cannot send a payment tagged")
	if w.switchReads() != 1 {
		t.Fatalf("switch reads = %d, want 1 (read fresh, just before signing)", w.switchReads())
	}
	w.setTagFree(true)
	got, err := w.pay()
	if err != nil {
		t.Fatal(err)
	}
	tag, _ := w.sent[0].tx["$i"].(map[string]any)["owner"].(map[string]any)["tenant"].(map[string]any)
	if w.sent[0].tx["$entry"] != "payinvoice" || tag["id"] != tenInvoiceTenant || tag["maxFee"] != got.PayerFee || got.PayerFee != "3500" {
		t.Fatalf("tx = %v, result %+v", w.sent[0].tx, got)
	}
	if w.switchReads() != 2 {
		t.Fatalf("switch reads = %d, want 2", w.switchReads())
	}
}

func TestMBATaggedPaymentThatNeedsApprovalIsSentWithTheSwitchOnRefusedOff(t *testing.T) {
	for _, how := range []string{"treasury", "cosign"} {
		t.Run(how, func(t *testing.T) {
			w := tenancyWorld(t)
			w.makeMember(tenInvoiceTenant, nil)
			if how == "treasury" {
				w.streams[vecIdentity]["hasTreasury"], w.streams[vecIdentity]["requiresTreasury"] = true, "1000"
				w.setKey(0, nil)
			} else {
				w.setKey(0, map[string]any{"coSignOver": "1000"})
			}
			// A co-sign threshold is a policy, so that key is refused as a policy key.
			mbRefused(t, w, ErrValidation, "Nothing was signed")
			w.setTagFree(true)
			if _, err := w.pay(); err != nil {
				t.Fatal(err)
			}
			tag, _ := w.sent[0].tx["$i"].(map[string]any)["owner"].(map[string]any)["tenant"].(map[string]any)
			if len(w.sent) != 1 || tag["id"] != tenInvoiceTenant {
				t.Fatalf("sent %v", w.sent)
			}
		})
	}
}

func TestMBASwitchReadThatFailsIsOff(t *testing.T) {
	w := tenancyWorld(t)
	w.makeMember(tenInvoiceTenant, nil)
	w.setKey(0, map[string]any{"rules": map[string]any{}})
	w.setTagFree(true)
	w.unreadable[w.client.TransferContract+":data"] = true
	mbRefused(t, w, ErrValidation, "spending policy cannot send a payment tagged")
}

func TestMBAnUntaggedTenancyInvoicePaymentThatNeedsApprovalStaysRefusedAndReadsNoSwitch(t *testing.T) {
	w := tenancyWorld(t)
	w.streams[vecIdentity]["hasTreasury"], w.streams[vecIdentity]["requiresTreasury"] = true, "1000"
	w.setKey(0, nil)
	w.setTagFree(true)
	mbRefused(t, w, ErrValidation, "a tenancy invoice")
	if w.switchReads() != 0 {
		t.Fatalf("switch reads = %d, want 0", w.switchReads())
	}
}

func TestMBTheOwnerKeysMemberPaymentNeverReadsTheSwitch(t *testing.T) {
	w := tenancyWorld(t)
	w.makeMember(tenInvoiceTenant, nil)
	w.setTagFree(true)
	if _, err := w.pay(); err != nil {
		t.Fatal(err)
	}
	if len(w.sent) != 1 || w.switchReads() != 0 {
		t.Fatalf("sent %d, switch reads %d", len(w.sent), w.switchReads())
	}
}
