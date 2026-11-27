"""Independent all-pairs reference: Floyd-Warshall bounds for a difference-constraint system."""

INF = float("inf")


def floyd_warshall_bounds(size, constraints, reference):
    """``constraints`` are ``(src, dst, weight)`` meaning ``x_dst - x_src <= weight``."""
    dist = [[INF] * size for _ in range(size)]
    for i in range(size):
        dist[i][i] = 0
    for src, dst, weight in constraints:
        dist[src][dst] = min(dist[src][dst], weight)
    for k in range(size):
        for i in range(size):
            for j in range(size):
                if dist[i][k] + dist[k][j] < dist[i][j]:
                    dist[i][j] = dist[i][k] + dist[k][j]
    return [(-dist[v][reference], dist[reference][v]) for v in range(size)]
