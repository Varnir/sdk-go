package varnir

import (
	"context"
	"errors"
	"regexp"

	al "github.com/activeledger/SDK-Golang/v2"
)

// LeaveResult is what LeaveTenant did.
type LeaveResult struct {
	// UMID is the leave transaction, or empty when there was nothing to leave.
	UMID string
	// AlreadyLeft is true when the ledger said this identity holds no
	// membership record: the outcome of a resend after a lost reply (the
	// first leave committed), and of an identity that never joined. Either
	// way it is not a member now.
	AlreadyLeft bool
}

// reNothingToLeave is Varnir.Tenants runLeave's exact words for "no record
// at all".
var reNothingToLeave = regexp.MustCompile(`holds no membership record: there is nothing to leave`)

// LeaveTenant leaves a tenancy: Varnir.Tenants `leave` clears this
// identity's membership record (`tm`), whichever tenant wrote it, signed
// with this identity's own key and nothing from the tenant, so a user never
// needs the tenant's help to leave. Only this identity's own stream is an
// input.
//
// tenantID (optional, 64 lowercase hex) names the tenant as $r.tenant: the
// ledger then refuses unless the record is that tenant's. Bad input and a
// missing TenantsContract are VALIDATION before anything is signed; any
// other refusal is the usual rejection error. A commit with no umid is
// OUTCOME_UNKNOWN.
//
// Leaving ends the membership record only: it does not clear markets
// eligibility, and the tenant's gateway may let the identity join again.
func (c *Client) LeaveTenant(ctx context.Context, tenantID string) (*LeaveResult, error) {
	if tenantID != "" && !hex64Pattern.MatchString(tenantID) {
		return nil, &Error{Code: ErrValidation, Message: "leaveTenant: tenantId must be the 64-character lowercase hex id of the tenant master stream."}
	}
	if tenantID != "" && tenantID == c.Identity {
		return nil, &Error{Code: ErrValidation, Message: "leaveTenant: tenantId names this identity, not a tenant master."}
	}
	if c.TenantsContract == "" {
		return nil, &Error{Code: ErrValidation, Message: "leaveTenant needs the Varnir.Tenants contract id, which this network's " +
			"config does not carry. Pass it as Options.TenantsContract when constructing the client."}
	}
	read := al.NewObject()
	if tenantID != "" {
		read.Set("tenant", tenantID)
	}
	tx := al.NewObject().
		Set("$contract", contractRef(c.TenantsContract)).
		Set("$namespace", c.Namespace).
		Set("$entry", "leave").
		// The only input: the contract refuses any other $i or $o.
		Set("$i", al.NewObject().Set("owner", al.NewObject().Set("$stream", c.Identity))).
		Set("$r", read).
		Set("$expire", c.expire())
	signature, err := c.sign(tx)
	if err != nil {
		return nil, err
	}
	res, err := c.Transport.SubmitDetailed(ctx, Envelope(tx, c.Identity, signature))
	if err != nil {
		var ve *Error
		if errors.As(err, &ve) && ve.Code != ErrNodeUnreachable && reNothingToLeave.MatchString(ve.Message) {
			return &LeaveResult{AlreadyLeft: true}, nil
		}
		return nil, err
	}
	if res.UMID == "" {
		return nil, &Error{Code: ErrOutcomeUnknown, Message: "The ledger accepted the leave but returned no transaction id to track it by."}
	}
	return &LeaveResult{UMID: res.UMID}, nil
}
