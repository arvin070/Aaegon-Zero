"""Adaptive deception with synthetic decoys.

- Every decoy needs an operator's approval. Dry-run mode, the default, deploys nothing.
- Decoy accounts must never exist on a real system.
- This service has no access to Docker. It controls the sensor only through one config
  file, and the two share no network.
"""
