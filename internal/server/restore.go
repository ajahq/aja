package server

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"time"

	"github.com/ajahq/aja/internal/grant"
	"github.com/ajahq/aja/internal/policy"

	"golang.org/x/crypto/ssh"
)

// restoreRequest rebuilds in-memory requests from their state file records.
// currentVersion is the current policy version: a pending request without
// the stored policy_version/requirements (written by an older version) is marked
// cancelled with reason policy_changed (fail closed).
// For K8s requests the token is never restored: the token is memory-only and
// a restart before the agent fetched it simply means the agent requests again.
//
// The connector is chosen by the version stored in the grant document
// (exactly grant.Version or exactly grant.K8sVersion; anything else, and a
// document whose header cannot even be parsed, is legacy: restored as
// cancelled when it was pending, never usable). Startup never
// fails over a state file written by an older server.
func restoreRequest(sr *stateRequest, currentVersion int) (*request, error) {
	var hdr struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(sr.GrantJSON, &hdr); err != nil || (hdr.Version != grant.Version && hdr.Version != grant.K8sVersion && hdr.Version != grant.K8sGrantVersion3 && hdr.Version != grant.K8sGrantVersion4 && hdr.Version != grant.AWSVersion) {
		rec := &request{
			grantJSON: sr.GrantJSON,
			agentName: sr.AgentName,
			isLegacy:  true,
		}
		digest := sha256.Sum256(sr.GrantJSON)
		rec.digest = digest[:]
		if sr.State == string(statePending) {
			rec.state = stateCancelled
			rec.cancelReason = strPtr("grant_format_changed")
		} else {
			rec.state = requestState(sr.State)
		}
		rec.decidedBy = sr.DecidedBy
		rec.decidedAt = sr.DecidedAt
		rec.policyVersion = sr.PolicyVersion
		if sr.Requirements != nil {
			rec.requirements = make([]policy.Requirement, len(*sr.Requirements))
			for i, q := range *sr.Requirements {
				rec.requirements[i] = policy.Requirement{Rule: q.Rule, Approvers: q.Approvers, Approvals: q.Approvals}
			}
		}
		if sr.Approvals != nil {
			rec.approvals = make([]requestApproval, len(*sr.Approvals))
			for i, a := range *sr.Approvals {
				rec.approvals[i] = requestApproval(a)
			}
		}
		if sr.ValidBefore != nil {
			tb, err := time.Parse(time.RFC3339, *sr.ValidBefore)
			if err != nil {
				return nil, fmt.Errorf("valid_before: %w", err)
			}
			rec.validBefore = tb
		}
		return rec, nil
	}
	if hdr.Version == grant.AWSVersion {
		var ag grant.AWSGrant
		if err := json.Unmarshal(sr.GrantJSON, &ag); err != nil {
			return nil, fmt.Errorf("grant: %w", err)
		}
		digest := sha256.Sum256(sr.GrantJSON)
		rec := &request{
			awsGrant:      &ag,
			grantJSON:     sr.GrantJSON,
			digest:        digest[:],
			agentName:     sr.AgentName,
			state:         requestState(sr.State),
			decidedBy:     sr.DecidedBy,
			decidedAt:     sr.DecidedAt,
			policyVersion: sr.PolicyVersion,
		}
		if sr.Requirements != nil {
			rec.requirements = make([]policy.Requirement, len(*sr.Requirements))
			for i, q := range *sr.Requirements {
				rec.requirements[i] = policy.Requirement{Rule: q.Rule, Approvers: q.Approvers, Approvals: q.Approvals}
			}
		}
		if rec.state == statePending && !storedRequirementsOK(rec, currentVersion) {
			rec.state = stateCancelled
			rec.cancelReason = strPtr("policy_changed")
		} else if rec.state == stateCancelled && rec.cancelReason == nil && sr.CancelReason != nil {
			rec.cancelReason = strPtr(*sr.CancelReason)
		}
		if sr.Approvals != nil {
			rec.approvals = make([]requestApproval, len(*sr.Approvals))
			for i, a := range *sr.Approvals {
				rec.approvals[i] = requestApproval(a)
			}
		}
		if sr.SealedCredentials != nil {
			rec.awsSealed = *sr.SealedCredentials
		}
		if sr.FailError != nil {
			rec.failError = sr.FailError
			rec.failDetail = sr.FailDetail
		}
		if sr.ValidBefore != nil {
			tb, err := time.Parse(time.RFC3339, *sr.ValidBefore)
			if err != nil {
				return nil, fmt.Errorf("valid_before: %w", err)
			}
			rec.validBefore = tb
		}
		if sr.Cleaned != nil {
			rec.k8sCleaned = *sr.Cleaned
		}
		// The two crash rules for AWS (issuing, and approved without
		// credentials) are applied once, with an audit entry, in New.
		return rec, nil
	}
	if hdr.Version == grant.K8sVersion || hdr.Version == grant.K8sGrantVersion3 || hdr.Version == grant.K8sGrantVersion4 {
		var kg grant.K8sGrant
		if err := json.Unmarshal(sr.GrantJSON, &kg); err != nil {
			return nil, fmt.Errorf("grant: %w", err)
		}
		digest := sha256.Sum256(sr.GrantJSON)
		rec := &request{
			k8sGrant:      &kg,
			grantJSON:     sr.GrantJSON,
			digest:        digest[:],
			agentName:     sr.AgentName,
			k8sCluster:    sr.Cluster,
			state:         requestState(sr.State),
			decidedBy:     sr.DecidedBy,
			decidedAt:     sr.DecidedAt,
			policyVersion: sr.PolicyVersion,
			operatorMode:  hdr.Version == grant.K8sGrantVersion3 || hdr.Version == grant.K8sGrantVersion4,
		}
		if rec.operatorMode {
			var recKey struct {
				RecipientKey string `json:"recipient_key"`
			}
			if err := json.Unmarshal(sr.GrantJSON, &recKey); err == nil {
				rec.recipientKey = recKey.RecipientKey
			}
		}
		// The allow rule that pre-approved the request
		// is restored, so the hourly allow-use count survives a
		// restart.
		if kg.AllowRule != nil {
			rec.allowRule = *kg.AllowRule
		}
		if sr.Requirements != nil {
			rec.requirements = make([]policy.Requirement, len(*sr.Requirements))
			for i, q := range *sr.Requirements {
				rec.requirements[i] = policy.Requirement{Rule: q.Rule, Approvers: q.Approvers, Approvals: q.Approvals}
			}
		}
		if rec.state == statePending && hdr.Version == grant.K8sGrantVersion3 {
			// A v3 grant has no quorum and the operator no longer accepts
			// it: a pending one could never be issued, so it is cancelled
			// (the agent asks again and gets a v4 grant).
			rec.state = stateCancelled
			rec.cancelReason = strPtr("grant_format_changed")
		} else if rec.state == statePending && !storedRequirementsOK(rec, currentVersion) {
			rec.state = stateCancelled
			rec.cancelReason = strPtr("policy_changed")
		} else if rec.state == stateCancelled && rec.cancelReason == nil && sr.CancelReason != nil {
			rec.cancelReason = strPtr(*sr.CancelReason)
		}
		if sr.Approvals != nil {
			rec.approvals = make([]requestApproval, len(*sr.Approvals))
			for i, a := range *sr.Approvals {
				rec.approvals[i] = requestApproval(a)
			}
		}
		if sr.Assertions != nil {
			rec.assertions = append(rec.assertions, *sr.Assertions...)
		}
		if sr.SealedToken != nil {
			rec.k8sSealedToken = *sr.SealedToken
		}
		if sr.FailError != nil {
			rec.failError = sr.FailError
			rec.failDetail = sr.FailDetail
		}
		if sr.ValidBefore != nil {
			tb, err := time.Parse(time.RFC3339, *sr.ValidBefore)
			if err != nil {
				return nil, fmt.Errorf("valid_before: %w", err)
			}
			rec.validBefore = tb
		}
		if sr.Cleaned != nil {
			rec.k8sCleaned = *sr.Cleaned
		}
		if sr.OpIssued != nil {
			rec.opIssued = *sr.OpIssued
		}
		if sr.OpGrantCreatedAt != nil {
			tc, err := time.Parse(time.RFC3339, *sr.OpGrantCreatedAt)
			if err != nil {
				return nil, fmt.Errorf("op_grant_created_at: %w", err)
			}
			rec.opGrantCreatedAt = tc
		}
		// State files written before the marker existed: an operator
		// request that has a sealed token or is cleaned was issued, so the
		// status poll must never fail it. valid_before proves nothing: the
		// approval stores a provisional one for every approved request.
		if rec.operatorMode && (rec.k8sSealedToken != "" || rec.k8sCleaned) {
			rec.opIssued = true
		}
		// A missing creation time (an old file) is stamped by the status
		// poll, so the operator timeout then counts from the restore.
		return rec, nil
	}
	var g grant.Grant
	if err := json.Unmarshal(sr.GrantJSON, &g); err != nil {
		return nil, fmt.Errorf("grant: %w", err)
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(sr.AgentPub))
	if err != nil {
		return nil, fmt.Errorf("agent_public_key: %w", err)
	}
	digest := sha256.Sum256(sr.GrantJSON)
	rec := &request{
		grant:         g,
		grantJSON:     sr.GrantJSON,
		digest:        digest[:],
		agentPub:      pub,
		agentName:     sr.AgentName,
		state:         requestState(sr.State),
		decidedBy:     sr.DecidedBy,
		decidedAt:     sr.DecidedAt,
		policyVersion: sr.PolicyVersion,
	}
	// The allow rule that pre-approved the request is
	// restored, so the hourly allow-use count survives a restart.
	if g.AllowRule != nil {
		rec.allowRule = *g.AllowRule
	}
	if sr.Requirements != nil {
		rec.requirements = make([]policy.Requirement, len(*sr.Requirements))
		for i, q := range *sr.Requirements {
			rec.requirements[i] = policy.Requirement{Rule: q.Rule, Approvers: q.Approvers, Approvals: q.Approvals}
		}
	}
	if rec.state == statePending && !storedRequirementsOK(rec, currentVersion) {
		rec.state = stateCancelled
		rec.cancelReason = strPtr("policy_changed")
	} else if rec.state == stateCancelled && rec.cancelReason == nil && sr.CancelReason != nil {
		rec.cancelReason = strPtr(*sr.CancelReason)
	}
	if sr.Approvals != nil {
		rec.approvals = make([]requestApproval, len(*sr.Approvals))
		for i, a := range *sr.Approvals {
			rec.approvals[i] = requestApproval(a)
		}
	}
	if sr.Assertions != nil {
		rec.assertions = append(rec.assertions, *sr.Assertions...)
	}
	if sr.Certificate != nil {
		rec.certificate = *sr.Certificate
	}
	if sr.KnownHosts != nil {
		rec.knownHosts = *sr.KnownHosts
	}
	if sr.Address != nil {
		rec.address = *sr.Address
	}
	if sr.Principal != nil {
		rec.principal = *sr.Principal
	}
	if sr.ValidBefore != nil {
		tb, err := time.Parse(time.RFC3339, *sr.ValidBefore)
		if err != nil {
			return nil, fmt.Errorf("valid_before: %w", err)
		}
		rec.validBefore = tb
	}
	rec.failError = sr.FailError
	rec.failDetail = sr.FailDetail
	return rec, nil
}

// legacy reports whether the record was restored from the state file with
// an old or unparseable grant format: it keeps its stored history but is
// never usable (it can never be approved, issued or signed for). Such a
// record has no parsed grant (grant is the zero value and k8sGrant is nil).
func (r *request) legacy() bool {
	return r.isLegacy
}

// storedRequirementsOK reports whether a request restored from the state
// file has its stored fields (policy_version and requirements) present
// and consistent with the current policy version. Fail closed: anything else
// is treated as stale.
func storedRequirementsOK(rec *request, currentVersion int) bool {
	return rec.policyVersion == currentVersion && len(rec.requirements) > 0
}
