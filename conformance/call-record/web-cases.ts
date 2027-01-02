/**
 * The cases of which servers a wallet can check a record of: the host of the server's DID must be on
 * the web, since the wallet reads its DID document to check a signature. A sender queues no record of
 * a server for which this is false.
 */

export interface WebCase {
  readonly iss: string;
  readonly onWeb: boolean;
  readonly description: string;
}

export function webCases(): WebCase[] {
  const on = (iss: string, description: string): WebCase => ({ iss, onWeb: true, description });
  const off = (iss: string, description: string): WebCase => ({ iss, onWeb: false, description });
  return [
    on('did:web:shop.example', 'A did:web on a public host.'),
    on('did:web:shop.example%3A8443', 'With a port.'),
    on('did:web:shop.example:path:x', 'With a path.'),
    on('did:webvh:QmScid:shop.example', 'A did:webvh.'),
    off('did:web:localhost', 'localhost.'),
    off('did:web:localhost%3A4444', 'localhost with a port.'),
    off('did:web:server.localhost', 'A name under localhost.'),
    off('did:web:127.0.0.1', 'A loopback address.'),
    off('did:web:127.0.0.1%3A4444', 'A loopback address with a port.'),
    off('did:web:10.0.0.5', 'A private address.'),
    off('did:web:192.168.1.7', 'Another private address.'),
    off('did:web:%5B%3A%3A1%5D', 'The IPv6 loopback.'),
    off('did:webvh:QmScid:localhost%3A4444', 'A did:webvh on localhost.'),
    off('did:key:z6Mk', 'A did:key, which names no host.'),
    off('', 'Nothing.'),
  ];
}
