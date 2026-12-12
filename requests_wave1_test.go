package varnir

import (
	"context"
	"strings"
	"testing"
)

// The request cases for the methods SDK parity wave 1 ported: order
// proposals, withdrawal holds, wallet checks, social recovery, leaveTenant,
// addKey's roles and useApiKey/useOwnKey. Each is answered only as far as
// the recorder reached - see requests_test.go.

const (
	vecHoldL1 = "HOLDL1"
	vecHoldL2 = "HOLDL2"
	// vecHoldCode is the speed-up code as the email prints it; the vector
	// pins that it is sent normalised.
	vecHoldCode = "abcd-efgh-jkmn-pqrs"
)

var (
	// vecOwnerMeta is the identity's authorities with this key as the stake
	// 100 owner (the key does not hash to the vector identity, so the owner
	// check reads them).
	vecOwnerMeta = `{"authorities":[{"public":"` + vecOwnWireKey + `","type":"secp256k1","stake":100,"label":"owner"}]}`
	// vecTreasuryMeta is the same key at stake 80 (a treasury key).
	vecTreasuryMeta = `{"authorities":[{"public":"` + vecOwnWireKey + `","type":"secp256k1","stake":80,"label":"treasury"}]}`
	vecHoldL1Doc    = `{"toAddress":"` + vecAddress + `","wallet":"WALLETSTREAM1","hold":{"id":"HOLDL1","kind":"l1","reason":"new-address","state":"held","until":"2099-01-01T00:00:00.000Z","failedAttempts":1}}`
	vecHoldL2Doc    = `{"to":"` + vecOther + `","hold":{"id":"HOLDL2","kind":"l2","reason":"new-address","state":"held","until":"2099-01-01T00:00:00.000Z","failedAttempts":0}}`
	vecOrderDoc     = `{"kind":"swap-order","umid":"UMIDPROPOSE","identity":"` + vecIdentity + `","order":{"maker":"` + vecIdentity +
		`","give":{"network":"TRX-NILE","token":"#native","amount":"1500000"},"want":{"network":"TRX-NILE","token":"#native","amount":"1500000"},` +
		`"expire":1800000000000,"salt":"aa"},"sig":"SIG","orderHash":"ORDERHASH","proposedBy":"` + strings.Repeat("f", 64) +
		`","at":"2020-01-01T00:00:00.000Z","expiresAt":"2099-01-01T00:00:00.000Z"}`
)

// committedWith is a committed ledger answer carrying $responses.
func committedWith(responses string) string {
	return `{"$summary":{"commit":1,"errors":[]},"$umid":"UMID-TEST","$responses":` + responses + `}`
}

func wave1Cases() map[string]methodCase {
	ctx := context.Background()
	leg := OrderLeg{Chain: "niles", Amount: "1.5"}
	order := CreateOrderOptions{Give: leg, Want: leg, ExpireMs: vecOrderExpire}
	meta := "/console/stream/" + vecIdentity + "%3Astream"
	state := "/console/stream/" + vecIdentity
	policyWindow := int64(86400000)
	yes := true

	return map[string]methodCase{
		// ---- G1: order proposals ------------------------------------------
		"getOrderProposal": {run: func(t *testing.T, c *Client, _ *recorder) {
			c.GetOrderProposal(ctx, "PROPORDER")
		}},
		"listPendingOrderApprovals": {run: func(t *testing.T, c *Client, _ *recorder) {
			c.ListPendingOrderApprovals(ctx)
		}},
		"proposeOrder": {run: func(t *testing.T, c *Client, _ *recorder) {
			// The default commit names no proposal stream, so this ends at
			// OUTCOME_UNKNOWN after the write - which is what is pinned.
			c.ProposeOrder(ctx, order)
		}},
		"approveOrder": {
			responses: map[string]string{"/console/stream/PROPORDER": vecOrderDoc, meta: vecTreasuryMeta, state: `{"restrictions":{}}`},
			run: func(t *testing.T, c *Client, _ *recorder) {
				if _, err := c.ApproveOrder(ctx, "PROPORDER"); err != nil {
					t.Fatalf("ApproveOrder: %v", err)
				}
			},
		},
		"voidOrderProposal": {
			responses: map[string]string{"/console/stream/PROPORDER": vecOrderDoc, meta: vecTreasuryMeta, state: `{"restrictions":{}}`},
			run: func(t *testing.T, c *Client, _ *recorder) {
				if _, err := c.VoidOrderProposal(ctx, "PROPORDER"); err != nil {
					t.Fatalf("VoidOrderProposal: %v", err)
				}
			},
		},
		"releaseOrderHold": {run: func(t *testing.T, c *Client, _ *recorder) {
			if _, err := c.ReleaseOrderHold(ctx, "HASH1", ""); err != nil {
				t.Fatalf("ReleaseOrderHold: %v", err)
			}
		}},
		"placeOrder": {
			// The recorder refused the state read; an unreadable state here
			// stops the order after the same two reads.
			responses: map[string]string{meta: vecOwnerMeta, state: `{"error":"refused"}`},
			run:       func(t *testing.T, c *Client, _ *recorder) { c.PlaceOrder(ctx, order) },
		},

		// ---- G2: withdrawal holds -----------------------------------------
		"getTransferHold": {run: func(t *testing.T, c *Client, _ *recorder) {
			c.GetTransferHold(ctx, vecHoldL1)
		}},
		"getWithdrawalHoldSetting": {run: func(t *testing.T, c *Client, _ *recorder) {
			c.GetWithdrawalHoldSetting(ctx)
		}},
		"speedUpTransfer.l1": {
			responses: map[string]string{
				meta: vecOwnerMeta, state: `{"restrictions":{}}`, "/console/stream/" + vecHoldL1: vecHoldL1Doc,
				"/": committedWith(`[{"hold":{"id":"HOLDL1","kind":"l1","state":"released-early","until":"2099-01-01T00:00:00.000Z"}}]`),
			},
			run: func(t *testing.T, c *Client, _ *recorder) {
				if _, err := c.SpeedUpTransfer(ctx, vecHoldL1, vecHoldCode); err != nil {
					t.Fatalf("SpeedUpTransfer: %v", err)
				}
			},
		},
		"speedUpTransfer.l2": {
			// Reads the hold stream twice (the active check, then its
			// recipient); the vector deduplicates.
			dedupe: true,
			responses: map[string]string{
				meta: vecOwnerMeta, state: `{"restrictions":{}}`, "/console/stream/" + vecHoldL2: vecHoldL2Doc,
				"/": committedWith(`[{"hold":{"id":"HOLDL2","kind":"l2","state":"released-early","until":"2099-01-01T00:00:00.000Z"}}]`),
			},
			run: func(t *testing.T, c *Client, _ *recorder) {
				if _, err := c.SpeedUpTransfer(ctx, vecHoldL2, vecHoldCode); err != nil {
					t.Fatalf("SpeedUpTransfer: %v", err)
				}
			},
		},
		"cancelHeldTransfer": {
			responses: map[string]string{"/console/stream/" + vecHoldL1: vecHoldL1Doc},
			run: func(t *testing.T, c *Client, _ *recorder) {
				if _, err := c.CancelHeldTransfer(ctx, vecHoldL1); err != nil {
					t.Fatalf("CancelHeldTransfer: %v", err)
				}
			},
		},
		"setWithdrawalHold.on": {run: func(t *testing.T, c *Client, _ *recorder) {
			if _, err := c.SetWithdrawalHold(ctx, true); err != nil {
				t.Fatalf("SetWithdrawalHold: %v", err)
			}
		}},
		"setWithdrawalHold.off": {
			responses: map[string]string{
				meta: vecOwnerMeta, state: `{"restrictions":{}}`,
				"/": committedWith(`[{"effectiveAt":"2099-01-01T00:00:00.000Z"}]`),
			},
			run: func(t *testing.T, c *Client, _ *recorder) {
				if _, err := c.SetWithdrawalHold(ctx, false); err != nil {
					t.Fatalf("SetWithdrawalHold: %v", err)
				}
			},
		},
		"learnKnownAddresses": {
			responses: map[string]string{"/": committedWith(`[{"added":2}]`)},
			run: func(t *testing.T, c *Client, _ *recorder) {
				// Upper-case and duplicate ids pin the lower-casing and dedupe.
				signs := []string{strings.Repeat("AA", 32), strings.Repeat("bb", 32), strings.Repeat("aa", 32)}
				if _, err := c.LearnKnownAddresses(ctx, signs, []string{strings.Repeat("cc", 32)}); err != nil {
					t.Fatalf("LearnKnownAddresses: %v", err)
				}
			},
		},
		"learnKnownAddresses.signOnly": {
			responses: map[string]string{"/": committedWith(`[{"added":1}]`)},
			run: func(t *testing.T, c *Client, _ *recorder) {
				if _, err := c.LearnKnownAddresses(ctx, []string{strings.Repeat("bb", 32)}, nil); err != nil {
					t.Fatalf("LearnKnownAddresses: %v", err)
				}
			},
		},

		// ---- G3: wallet check (each answer is malformed, so each stops at
		// its one request) --------------------------------------------------
		"quoteWalletCheck": {run: func(t *testing.T, c *Client, _ *recorder) {
			c.QuoteWalletCheck(ctx, QuoteWalletCheckOptions{})
		}},
		"quoteWalletCheck.deep": {run: func(t *testing.T, c *Client, _ *recorder) {
			c.QuoteWalletCheck(ctx, QuoteWalletCheckOptions{Depth: "deep", Size: "medium", Multisig: true, Premium: true})
		}},
		"listWalletChecks": {run: func(t *testing.T, c *Client, _ *recorder) {
			c.ListWalletChecks(ctx, 0, "")
		}},
		"listWalletChecks.cursor": {run: func(t *testing.T, c *Client, _ *recorder) {
			c.ListWalletChecks(ctx, 5, "1700000000000."+vecCheckID)
		}},
		"getWalletCheck": {run: func(t *testing.T, c *Client, _ *recorder) {
			c.GetWalletCheck(ctx, vecCheckID)
		}},
		"shareWalletCheck": {run: func(t *testing.T, c *Client, _ *recorder) {
			c.ShareWalletCheck(ctx, vecCheckID)
		}},
		"revokeWalletCheckShare": {run: func(t *testing.T, c *Client, _ *recorder) {
			c.RevokeWalletCheckShare(ctx, vecCheckID)
		}},
		"checkWallet": {run: func(t *testing.T, c *Client, _ *recorder) {
			c.CheckWallet(ctx, CheckWalletOptions{Address: vecAddress})
		}},

		// ---- G5: leaveTenant ----------------------------------------------
		"leaveTenant": {run: func(t *testing.T, c *Client, _ *recorder) {
			c.TenantsContract = strings.Repeat("d", 64)
			if _, err := c.LeaveTenant(ctx, ""); err != nil {
				t.Fatalf("LeaveTenant: %v", err)
			}
		}},
		"leaveTenant.tenantId": {run: func(t *testing.T, c *Client, _ *recorder) {
			c.TenantsContract = strings.Repeat("d", 64)
			if _, err := c.LeaveTenant(ctx, strings.Repeat("e", 64)); err != nil {
				t.Fatalf("LeaveTenant: %v", err)
			}
		}},

		// ---- addKey: every role, scopes and spend policy --------------------
		"addKey.offledger": {run: func(t *testing.T, c *Client, _ *recorder) {
			mustAddKey(t, c, AddKeyOptions{PublicKey: vecPublicKey, Role: RoleOffledger, Scopes: []string{"invoices:create", "webhooks:manage"}})
		}},
		"addKey.offledger.noScopes": {run: func(t *testing.T, c *Client, _ *recorder) {
			mustAddKey(t, c, AddKeyOptions{PublicKey: vecPublicKey, Role: RoleOffledger})
		}},
		"addKey.proposer.policy": {run: func(t *testing.T, c *Client, _ *recorder) {
			mustAddKey(t, c, AddKeyOptions{PublicKey: vecPublicKey, Role: RoleProposer, Policy: &SpendPolicy{
				CoSignOver:        "5000000",
				Rules:             []AssetRule{{Asset: "TRX-NILE:#native", PerTxMax: "1000000", PeriodCap: "9000000", WindowMs: &policyWindow}},
				Recipients:        []string{vecOther},
				AssetsAllowlisted: &yes,
			}})
		}},
		"addKey.verifier": {run: func(t *testing.T, c *Client, _ *recorder) {
			mustAddKey(t, c, AddKeyOptions{PublicKey: vecPublicKey, Role: RoleVerifier})
		}},
		"addKey.dual.perAsset": {run: func(t *testing.T, c *Client, _ *recorder) {
			mustAddKey(t, c, AddKeyOptions{PublicKey: vecPublicKey, Role: RoleDual,
				ApprovalThresholdPerAsset: []AssetThreshold{{Asset: "TRX-NILE.#native", Threshold: "0"}}})
		}},
		"addKey.readonly.scopes": {run: func(t *testing.T, c *Client, _ *recorder) {
			mustAddKey(t, c, AddKeyOptions{PublicKey: vecPublicKey, Role: RoleReadonly, Scopes: []string{"webhooks:manage"}, Type: "secp256k1"})
		}},

		// ---- useApiKey / useOwnKey: which key signs an API request ---------
		"useApiKey.setWebhookUrl": {run: func(t *testing.T, c *Client, _ *recorder) {
			useVectorAPIKey(t, c)
			c.SetWebhookUrl(ctx, "https://example.test/hook")
		}},
		"useApiKey.quoteWalletCheck": {run: func(t *testing.T, c *Client, _ *recorder) {
			// Wallet checks are owner-only and ignore the attached key.
			useVectorAPIKey(t, c)
			c.QuoteWalletCheck(ctx, QuoteWalletCheckOptions{})
		}},
		"useOwnKey.setWebhookUrl": {run: func(t *testing.T, c *Client, _ *recorder) {
			useVectorAPIKey(t, c)
			c.UseOwnKey()
			c.SetWebhookUrl(ctx, "https://example.test/hook")
		}},
	}
}

func mustAddKey(t *testing.T, c *Client, opts AddKeyOptions) {
	t.Helper()
	if _, err := c.AddKeyWithOptions(context.Background(), opts); err != nil {
		t.Fatalf("AddKeyWithOptions: %v", err)
	}
}

func useVectorAPIKey(t *testing.T, c *Client) {
	t.Helper()
	public, err := PublicKeyFor(vecAPIPrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.UseApiKey(KeyPair{Type: "secp256k1", PrivateKey: vecAPIPrivateKey, PublicKey: public}); err != nil {
		t.Fatal(err)
	}
}
