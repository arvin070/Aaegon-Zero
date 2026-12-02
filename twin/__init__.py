"""Isolated cyber digital twin.

Simulations use only an in-memory copy of the model. This package cannot run exploits,
contact assets or change real systems. Results are advice for people to review and must
never trigger a response by themselves.
"""

# Change this whenever the same inputs could give different results, including after
# changes to prediction.attack_graph or prediction.paths.
ENGINE_VERSION = "1"
