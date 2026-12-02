import type { CDPSession } from 'playwright';
import { evidenceId, type RawEvidence } from '../model.js';
import { networkOrigin } from './scope.js';
import type { CaptureWriter } from './writer.js';

interface Connection {
  metadata: RawEvidence;
  frames: number;
  stored?: boolean;
}

export function observeSockets(client: CDPSession, writer: CaptureWriter, target: string): () => void {
  const sockets = new Map<string, Connection>();
  let stopped = false;

  function persistMetadata(connection: Connection): boolean {
    connection.stored ??= writer.emit(connection.metadata);
    return connection.stored;
  }

  client.on('Network.webSocketCreated', ({ requestId, url }) => {
    if (stopped) return;
    const origin = networkOrigin(url);
    if (!origin || !writer.origins.has(origin)) {
      writer.stats.excludedSockets++;
      writer.omit('OUT_OF_SCOPE_WEBSOCKET');
    } else if (sockets.size >= writer.budgets.sockets) {
      writer.stats.droppedSockets++;
      writer.omit('TARGET_SOCKETS');
    } else {
      sockets.set(requestId, { frames: 0, metadata: {
        id: evidenceId(), type: 'ws', url, time: new Date().toISOString(), state: 'metadata', target,
      } });
    }
  });
  client.on('Network.webSocketHandshakeResponseReceived', ({ requestId, response }) => {
    const connection = sockets.get(requestId);
    if (!connection) return;
    connection.metadata.status = response.status;
    persistMetadata(connection);
  });
  client.on('Network.webSocketFrameError', ({ requestId }) => {
    const connection = sockets.get(requestId);
    if (!connection) return;
    if (connection.stored === undefined) {
      connection.metadata.state = 'failed';
      connection.metadata.failure = 'WEBSOCKET_ERROR';
      persistMetadata(connection);
    } else if (connection.stored) {
      writer.emit({ id: evidenceId(), type: 'ws', url: connection.metadata.url, time: new Date().toISOString(),
        state: 'failed', failure: 'WEBSOCKET_ERROR', parentId: connection.metadata.id, target });
    }
  });
  client.on('Network.webSocketClosed', ({ requestId }) => {
    const connection = sockets.get(requestId);
    if (connection) persistMetadata(connection);
    sockets.delete(requestId);
  });

  function frame(id: string, opcode: number, payload: string, direction: 'sent' | 'received'): void {
    const connection = sockets.get(id);
    if (!connection) return;
    if (opcode !== 1 && opcode !== 2) {
      writer.omit('WEBSOCKET_CONTROL_OR_CONTINUATION');
      return;
    }
    if (connection.frames >= writer.budgets.frames || !persistMetadata(connection)) {
      writer.stats.droppedFrames++;
      writer.omit(connection.frames >= writer.budgets.frames ? 'SOCKET_FRAMES' : 'SOCKET_PARENT_OMITTED');
      return;
    }
    connection.frames++;
    const binary = opcode === 2;
    const bytes = Buffer.byteLength(payload, binary ? 'base64' : 'utf8');
    const limit = writer.limit({ ...connection.metadata, resource: 'WebSocket', mime: 'text/plain' });
    const state = !limit ? 'policy_limit' : bytes > limit ? 'body_limit' : binary ? 'binary' : 'captured';
    writer.emit({
      id: evidenceId(), type: 'ws_frame', url: connection.metadata.url, time: new Date().toISOString(),
      direction, parentId: connection.metadata.id, bytes, state, target, resource: 'WebSocket',
      ...(state === 'captured' ? { body: payload, mime: 'text/plain' } : {}),
    });
  }

  client.on('Network.webSocketFrameReceived', ({ requestId, response }) => {
    frame(requestId, response.opcode, response.payloadData, 'received');
  });
  client.on('Network.webSocketFrameSent', ({ requestId, response }) => {
    frame(requestId, response.opcode, response.payloadData, 'sent');
  });

  return () => {
    stopped = true;
    for (const connection of sockets.values()) {
      if (connection.stored === undefined) connection.metadata.state = 'interrupted';
      persistMetadata(connection);
    }
    sockets.clear();
  };
}
