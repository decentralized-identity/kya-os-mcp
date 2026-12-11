/**
 * The forms a workload presents its identity in, named once: the X.509-SVID of its mutual TLS
 * connection, a WIT with its proof, and a JWT-SVID. The WIMSE integration verifies each. The
 * list is kept outside the integration, so that a reader of a record that names a form reads
 * it with no integration loaded.
 */

import { deepFreeze } from './deep-freeze.js';

/** The forms a workload's identity is presented in. */
export const WORKLOAD_CREDENTIAL_FORMS = deepFreeze(['x509-svid', 'wit', 'jwt-svid'] as const);
/** One of {@link WORKLOAD_CREDENTIAL_FORMS}. */
export type WorkloadCredentialForm = (typeof WORKLOAD_CREDENTIAL_FORMS)[number];
