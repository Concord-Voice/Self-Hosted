const EMPTY_SOCKET_SET: ReadonlySet<string> = new Set();

/**
 * In-memory index of active authenticated Socket.IO connections per userId.
 * Allows cross-replica tier-change enforcement to evict idle sockets that have
 * not yet joined a room or have already left one.
 */
export class UserSocketIndex {
  private readonly socketsByUser = new Map<string, Set<string>>();

  add(userId: string, socketId: string): void {
    if (!userId || !socketId) return;
    let sockets = this.socketsByUser.get(userId);
    if (!sockets) {
      sockets = new Set<string>();
      this.socketsByUser.set(userId, sockets);
    }
    sockets.add(socketId);
  }

  remove(userId: string, socketId: string): void {
    const sockets = this.socketsByUser.get(userId);
    if (!sockets) return;
    sockets.delete(socketId);
    if (sockets.size === 0) {
      this.socketsByUser.delete(userId);
    }
  }

  getSockets(userId: string): ReadonlySet<string> {
    const sockets = this.socketsByUser.get(userId);
    return sockets ? new Set(sockets) : EMPTY_SOCKET_SET;
  }

  getActiveUserIds(): string[] {
    return [...this.socketsByUser.keys()];
  }

  size(): number {
    let total = 0;
    for (const sockets of this.socketsByUser.values()) {
      total += sockets.size;
    }
    return total;
  }
}
