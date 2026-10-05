/*******************************************************************************
 *
 *  Copyright (c) 2022 Contributors to the Eclipse Foundation
 *
 *  All rights reserved. This program and the accompanying materials
 *  are made available under the terms of the Eclipse Public License v1.0
 *  and Eclipse Distribution License v. 1.0 which accompanies this distribution.
 *
 *  The Eclipse Public License is available at
 *     http://www.eclipse.org/legal/epl-v10.html
 *  and the Eclipse Distribution License is available at
 *     http://www.eclipse.org/org/documents/edl-v10.html.
 *
 *  SPDX-License-Identifier: EPL-1.0
 *
 *  Contributors:
 *     Achim Kraus    - initial port for zephyr
 *
 *******************************************************************************/

#include <version.h>
#if KERNELVERSION < 0x3050000
#include <zephyr/random/rand32.h>
#else
#include <zephyr/random/random.h>
#endif

#include "tinydtls.h"
#include "dtls_prng.h"

/**
 * Fills \p buf with \p len random bytes. This is the default
 * implementation for dtls_prng().  You might want to change dtls_prng() to use
 * a better PRNG on your specific platform.
 */
int
dtls_prng(unsigned char *buf, size_t len) {
  return sys_csrand_get(buf, len) == 0 ? 1 : 0;
}

void
dtls_prng_init(unsigned seed) {
  (void) seed;
}
