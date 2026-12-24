import { describe, expect, it } from 'vitest';
import { UserSocketIndex } from '../src/lib/userSocketIndex.js';

describe('UserSocketIndex', () => {
  it('tracks multiple sockets per user and prunes empty user entries on remove', () => {
    const index = new UserSocketIndex();
    expect(index.size()).toBe(0);
    expect(index.getActiveUserIds()).toEqual([]);
    expect(index.getSockets('user-1').size).toBe(0);

    index.add('user-1', 'sock-a');
    index.add('user-1', 'sock-b');
    index.add('user-2', 'sock-c');
    index.add('', 'sock-ignored');
    index.add('user-3', '');

    expect(index.size()).toBe(3);
    expect(index.getActiveUserIds()).toEqual(['user-1', 'user-2']);
    expect([...index.getSockets('user-1')]).toEqual(['sock-a', 'sock-b']);

    index.remove('user-1', 'sock-a');
    expect(index.size()).toBe(2);
    expect([...index.getSockets('user-1')]).toEqual(['sock-b']);

    index.remove('user-1', 'sock-b');
    index.remove('user-missing', 'sock-x');
    expect(index.size()).toBe(1);
    expect(index.getActiveUserIds()).toEqual(['user-2']);
    expect(index.getSockets('user-1').size).toBe(0);
  });
});
