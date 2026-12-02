# Decides whether a containment action is allowed. Restart OPA after editing this file
# or data.json. Undoing an action never uses this policy.
#
# An action is allowed only if every check in "allow" is true. A missing or misspelled
# value makes its check undefined, so the action is denied. The "deny" rules explain
# common reasons, and also block the action.
#
# The response service and each device have their own fixed limits. This policy can make
# those limits stricter, but cannot relax them.
package aegis.response

version := "1"

settings := data.aegis.settings

action := input.action.type

max_duration := settings.max_duration_seconds[action]

required_approvals := settings.required_approvals[action]

default allow := false

allow if {
	count(deny) == 0
	input.stage in {"propose", "approve", "dispatch"}
	input.mode in {"dry_run", "enforce"}
	input.emergency_stop == false
	input.audit_valid == true
	input.asset.authorized == true
	action in settings.allowed_actions
	input.action.duration_seconds >= settings.min_duration_seconds
	input.action.duration_seconds <= max_duration
	input.active.on_asset < settings.max_active_per_asset
	required_approvals >= 1
	risk_allowed
	approvals_allowed
	isolation_allowed
}

# An operator's own proposal does not need a risk score, but does need approval.
risk_allowed if input.action.source == "operator"

risk_allowed if {
	input.action.source == "engine"
	input.risk_score >= settings.min_engine_risk[action]
}

approvals_allowed if input.stage in {"propose", "approve"}

approvals_allowed if {
	input.stage == "dispatch"
	input.valid_approvals >= required_approvals
}

isolation_allowed if action in {"block_address", "restrict_session", "suspend_process"}

# Isolation needs a known asset that is not critical.
isolation_allowed if {
	action == "isolate_host"
	input.asset.criticality in settings.isolation_criticality
	input.active.isolated_assets < settings.max_isolated_assets
}

deny contains "The emergency stop is on" if input.emergency_stop != false

deny contains "The audit log could not be verified" if input.audit_valid != true

deny contains "The asset is not authorized" if input.asset.authorized != true

deny contains "This action is not allowed" if not action in settings.allowed_actions

deny contains "The duration is outside the allowed range" if {
	input.action.duration_seconds > max_duration
}

deny contains "The duration is outside the allowed range" if {
	input.action.duration_seconds < settings.min_duration_seconds
}

deny contains "Too many restrictions are active on this asset" if {
	input.active.on_asset >= settings.max_active_per_asset
}

deny contains "The risk is too low for a suggested action" if {
	input.action.source == "engine"
	input.risk_score < settings.min_engine_risk[action]
}

deny contains "The action does not have enough valid approvals" if {
	input.stage == "dispatch"
	input.valid_approvals < required_approvals
}

deny contains "Critical or unlisted assets cannot be isolated" if {
	action == "isolate_host"
	not input.asset.criticality in settings.isolation_criticality
}

deny contains "Too many assets are already isolated" if {
	action == "isolate_host"
	input.active.isolated_assets >= settings.max_isolated_assets
}

decision := {
	"allow": allow,
	"reasons": sort(deny),
	"required_approvals": required_approvals,
	"version": version,
}
