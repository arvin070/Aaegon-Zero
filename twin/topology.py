"""Shows the twin's assets, services, accounts and connections as a graph."""

from prediction.infrastructure import INTERNET
from twin.model import TwinModel
from twin.schemas import Topology, TopologyLink, TopologyNode


def build_topology(model: TwinModel) -> Topology:
    infrastructure = model.infrastructure
    nodes = [TopologyNode(id=INTERNET, kind="internet", label="Internet")]
    links: list[TopologyLink] = []

    for asset in infrastructure.assets:
        nodes.append(
            TopologyNode(
                id=f"asset:{asset.id}",
                kind="asset",
                label=asset.name,
                criticality=asset.criticality,
            )
        )
        for service in asset.services:
            service_id = f"service:{asset.id}:{service.name}"
            nodes.append(
                TopologyNode(id=service_id, kind="service", label=service.name)
            )
            links.append(
                TopologyLink(
                    source=f"asset:{asset.id}",
                    target=service_id,
                    kind="hosts",
                    detail=service.endpoint,
                )
            )

    def node_id(asset_id: str) -> str:
        return INTERNET if asset_id == INTERNET else f"asset:{asset_id}"

    for rule in infrastructure.reachability:
        links.append(
            TopologyLink(
                source=node_id(rule.source),
                target=node_id(rule.target),
                kind="can_connect",
                detail=", ".join(rule.endpoints),
            )
        )
    for connection in model.observed:
        links.append(
            TopologyLink(
                source=node_id(connection.source),
                target=node_id(connection.target),
                kind="observed_connection",
                detail=connection.endpoint,
            )
        )

    for identity in infrastructure.identities:
        identity_id = f"identity:{identity.id}"
        nodes.append(TopologyNode(id=identity_id, kind="identity", label=identity.id))
        links += [
            TopologyLink(source=identity_id, target=node_id(session), kind="signs_in")
            for session in identity.sessions
        ]
        for grant in identity.grants:
            target = (
                f"service:{grant.asset}:{grant.service}"
                if grant.service
                else node_id(grant.asset)
            )
            links.append(
                TopologyLink(
                    source=identity_id,
                    target=target,
                    kind="has_access",
                    detail=grant.level.value,
                )
            )
    return Topology(nodes=tuple(nodes), links=tuple(links))
