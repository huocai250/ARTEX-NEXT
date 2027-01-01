// 星链页面的纯投影逻辑：只重排后端真实节点与边，不推断成功、不补造节点。
export interface StarNodeLike {
  id: string;
  round: number;
  started_at: string;
  kind: string;
  title?: string;
}

export interface StarEdgeLike {
  from: string;
  to: string;
  label: string;
}

export interface StarRound<T extends StarNodeLike> {
  round: number;
  nodes: T[];
}

export function groupStarRounds<T extends StarNodeLike>(nodes: T[]): StarRound<T>[] {
  const ordered = nodes
    .map((node, index) => ({ node, index }))
    .sort(
      (a, b) => a.node.round - b.node.round || a.node.started_at.localeCompare(b.node.started_at) || a.index - b.index,
    );
  const rounds: StarRound<T>[] = [];
  for (const { node } of ordered) {
    const last = rounds.at(-1);
    if (last?.round === node.round) last.nodes.push(node);
    else rounds.push({ round: node.round, nodes: [node] });
  }
  return rounds;
}

export function outgoingStarLinks<T extends StarNodeLike>(
  from: string,
  edges: StarEdgeLike[],
  nodes: T[],
): { edge: StarEdgeLike; target: T | undefined }[] {
  const byId = new Map(nodes.map((node) => [node.id, node]));
  return edges.filter((edge) => edge.from === from).map((edge) => ({ edge, target: byId.get(edge.to) }));
}
