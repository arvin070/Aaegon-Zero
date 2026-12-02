"""Policy-controlled, reversible containment.

Alerts and models can only suggest actions. Before anything is applied, four checks
must all allow it: fixed limits in code, Open Policy Agent, signed human approval, and
the device's own root-owned policy. Undoing an action never needs approval.
"""
