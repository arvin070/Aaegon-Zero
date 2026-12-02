"""Trains the temporal GNN with PyTorch. Only the training image includes PyTorch."""

import copy
from collections.abc import Sequence
from dataclasses import dataclass

import numpy as np
import torch
from torch import Tensor, nn

from prediction.gnn import (
    BLOCKED,
    FEATURE_COUNT,
    HIDDEN,
    LAYERS,
    MAX_NODES,
    RELATIONS,
    TemporalGNN,
    encode,
)
from prediction.sequences import NO_STAGE_INDEX, OUTCOMES, StageSequence

BATCH_SIZE = 64
MAX_EPOCHS = 200
PATIENCE = 15
IGNORED = -100  # Positions without a known outcome.
SEED = 42


class _Network(nn.Module):
    """The calculation here must match prediction.gnn.TemporalGNN exactly."""

    def __init__(self) -> None:
        super().__init__()
        sizes = [FEATURE_COUNT] + [HIDDEN] * LAYERS
        self.own = nn.ParameterList()
        self.relation = nn.ParameterList()
        self.bias = nn.ParameterList()
        self.decay = nn.ParameterList()
        for size in sizes[:-1]:
            own = torch.empty(size, HIDDEN)
            relation = torch.empty(RELATIONS, size, HIDDEN)
            nn.init.xavier_uniform_(own)
            for matrix in relation:
                nn.init.xavier_uniform_(matrix)
            self.own.append(nn.Parameter(own))
            self.relation.append(nn.Parameter(relation))
            self.bias.append(nn.Parameter(torch.zeros(HIDDEN)))
            self.decay.append(nn.Parameter(torch.full((RELATIONS,), -2.0)))
        self.output = nn.Linear(HIDDEN, len(OUTCOMES))

    def forward(
        self, features: Tensor, links: Tensor, hours: Tensor, current: Tensor
    ) -> Tensor:
        hidden = features
        counts = links.sum(dim=3, keepdim=True).clamp(min=1)
        for own, relation, bias, raw_decay in zip(
            self.own, self.relation, self.bias, self.decay, strict=True
        ):
            decay = nn.functional.softplus(raw_decay)[None, :, None, None]
            weights = links * torch.exp(-decay * hours[:, None]) / counts
            messages = torch.einsum("brij,bjf,rfh->bih", weights, hidden, relation)
            hidden = torch.tanh(hidden @ own + messages + bias)
        logits = self.output(hidden)
        blocked = nn.functional.one_hot(current, len(OUTCOMES)).bool()
        return logits.masked_fill(blocked, BLOCKED)

    def export(self, blend_weight: float) -> TemporalGNN:
        def array(tensor: Tensor) -> np.ndarray:
            return tensor.detach().numpy().astype(np.float64)

        arrays = {
            # PyTorch stores this as outputs x inputs, so transpose it.
            "output": array(self.output.weight).T.copy(),
            "output_bias": array(self.output.bias),
        }
        for layer in range(LAYERS):
            arrays[f"self_{layer}"] = array(self.own[layer])
            arrays[f"relation_{layer}"] = array(self.relation[layer])
            arrays[f"bias_{layer}"] = array(self.bias[layer])
            arrays[f"decay_{layer}"] = array(self.decay[layer])
        return TemporalGNN(arrays, blend_weight)


@dataclass(frozen=True, slots=True)
class _Data:
    features: Tensor
    links: Tensor
    hours: Tensor
    current: Tensor
    targets: Tensor

    def select(self, rows: Tensor) -> "_Data":
        return _Data(
            self.features[rows],
            self.links[rows],
            self.hours[rows],
            self.current[rows],
            self.targets[rows],
        )


def _prepare(sequences: Sequence[StageSequence]) -> _Data:
    """Pad every sequence to one size and find the stage that follows each step."""
    total = len(sequences)
    features = np.zeros((total, MAX_NODES, FEATURE_COUNT), dtype=np.float32)
    links = np.zeros((total, RELATIONS, MAX_NODES, MAX_NODES), dtype=np.float32)
    hours = np.zeros((total, MAX_NODES, MAX_NODES), dtype=np.float32)
    current = np.zeros((total, MAX_NODES), dtype=np.int64)
    targets = np.full((total, MAX_NODES), IGNORED, dtype=np.int64)
    for row, sequence in enumerate(sequences):
        data = encode(sequence.steps)
        size = len(data.current)
        features[row, :size] = data.features
        links[row, :, :size, :size] = data.links
        hours[row, :size, :size] = data.hours
        current[row, :size] = data.current
        targets[row, : size - 1] = data.current[1:]
        if sequence.ended:
            targets[row, size - 1] = NO_STAGE_INDEX
    arrays = (features, links, hours, current, targets)
    return _Data(*(torch.from_numpy(array) for array in arrays))


def _loss(network: _Network, data: _Data) -> Tensor:
    logits = network(data.features, data.links, data.hours, data.current)
    return nn.functional.cross_entropy(
        logits.flatten(0, 1), data.targets.flatten(), ignore_index=IGNORED
    )


def train(
    fit: Sequence[StageSequence], validation: Sequence[StageSequence]
) -> TemporalGNN:
    """Train with early stopping. The caller chooses the final blend weight."""
    torch.manual_seed(SEED)
    torch.set_num_threads(4)
    fit_data, validation_data = _prepare(fit), _prepare(validation)
    network = _Network()
    optimizer = torch.optim.AdamW(network.parameters(), lr=0.01, weight_decay=0.01)

    best_loss = float("inf")
    best_state = copy.deepcopy(network.state_dict())
    waited = 0
    for _ in range(MAX_EPOCHS):
        network.train()
        for rows in torch.randperm(len(fit)).split(BATCH_SIZE):
            batch = fit_data.select(rows)
            if (batch.targets == IGNORED).all():
                continue
            optimizer.zero_grad()
            _loss(network, batch).backward()
            nn.utils.clip_grad_norm_(network.parameters(), 1.0)
            optimizer.step()

        network.eval()
        with torch.no_grad():
            current_loss = _loss(network, validation_data).item()
        if current_loss < best_loss - 1e-4:
            best_loss, waited = current_loss, 0
            best_state = copy.deepcopy(network.state_dict())
        else:
            waited += 1
            if waited >= PATIENCE:
                break
    network.load_state_dict(best_state)
    return network.export(blend_weight=1.0)
