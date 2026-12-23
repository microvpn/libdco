// SPDX-License-Identifier: MPL-2.0
/*
 * libdco — the userspace backend's table limits, also read by its tests
 *
 * A build may set either with -D; each is counted exactly.
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Pablo Renero <pablo.renero@cipherscale.com>
 */

#ifndef UDCO_LIMITS_H
#define UDCO_LIMITS_H

/* Peers per interface */
#ifndef UDCO_MAX_PEERS
#define UDCO_MAX_PEERS 4096
#endif
_Static_assert(UDCO_MAX_PEERS > 0 && UDCO_MAX_PEERS <= (1 << 20),
	       "UDCO_MAX_PEERS out of range");

/* Routes per interface (ldco_route_add()) */
#ifndef UDCO_MAX_ROUTES
#define UDCO_MAX_ROUTES 65536
#endif
_Static_assert(UDCO_MAX_ROUTES > 0 && UDCO_MAX_ROUTES <= (1 << 20),
	       "UDCO_MAX_ROUTES out of range");

#endif /* UDCO_LIMITS_H */
