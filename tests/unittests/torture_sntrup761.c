/*
 * torture_sntrup761.c - Unit tests for sntrup761x25519 key exchange
 *
 * This file is part of the SSH Library
 *
 * Copyright (c) 2026 Hamas A. Rahman
 *
 * The SSH Library is free software; you can redistribute it and/or modify
 * it under the terms of the GNU Lesser General Public License as published by
 * the Free Software Foundation; either version 2.1 of the License, or (at your
 * option) any later version.
 *
 * The SSH Library is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY
 * or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU Lesser General Public
 * License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with the SSH Library; see the file COPYING.  If not, write to
 * the Free Software Foundation, Inc., 59 Temple Place - Suite 330, Boston,
 * MA 02111-1307, USA.
 */

#include "config.h"

#define LIBSSH_STATIC

#include "libssh/sntrup761.h"
#include "torture.h"

#include <string.h>

static size_t g_random_calls = 0;
static size_t g_fail_at_call = 0;
static int g_fail_on_len = 0;

static void reset_random_mock(size_t fail_at_call, int fail_on_len)
{
    g_random_calls = 0;
    g_fail_at_call = fail_at_call;
    g_fail_on_len = fail_on_len;
}

static int torture_sntrup761_get_random(void *where, int len, int strong)
{
    g_random_calls++;
    if ((g_fail_at_call > 0 && g_random_calls == g_fail_at_call) ||
        (g_fail_on_len > 0 && len == g_fail_on_len)) {
        return 0;
    }

    return ssh_get_random(where, len, strong);
}

#define ssh_get_random torture_sntrup761_get_random
#include "sntrup761.c"
#undef ssh_get_random

static void torture_sntrup761_roundtrip(void **state)
{
    ssh_session client = NULL;
    ssh_session server = NULL;
    int rc;

    (void)state;

    if (ssh_fips_mode()) {
        skip();
    }

    client = ssh_new();
    assert_non_null(client);
    server = ssh_new();
    assert_non_null(server);
    server->server = 1;

    reset_random_mock(0, 0);
    rc = ssh_sntrup761x25519_init(client);
    assert_ssh_return_code(client, rc);
    assert_true(g_random_calls >= 1523);

    rc = ssh_sntrup761x25519_init(server);
    assert_ssh_return_code(server, rc);

    memcpy(server->next_crypto->curve25519_client_pubkey,
           client->next_crypto->curve25519_client_pubkey,
           CURVE25519_PUBKEY_SIZE);
    memcpy(server->next_crypto->sntrup761_client_pubkey,
           client->next_crypto->sntrup761_client_pubkey,
           SNTRUP761_PUBLICKEY_SIZE);

    reset_random_mock(0, 0);
    rc = ssh_sntrup761x25519_build_k(server);
    assert_ssh_return_code(server, rc);
    assert_int_equal(g_random_calls, 761);
    assert_non_null(server->next_crypto->hybrid_shared_secret);
    assert_int_equal(ssh_string_len(server->next_crypto->hybrid_shared_secret),
                     SHA512_DIGEST_LEN);

    memcpy(client->next_crypto->curve25519_server_pubkey,
           server->next_crypto->curve25519_server_pubkey,
           CURVE25519_PUBKEY_SIZE);
    memcpy(client->next_crypto->sntrup761_ciphertext,
           server->next_crypto->sntrup761_ciphertext,
           SNTRUP761_CIPHERTEXT_SIZE);

    rc = ssh_sntrup761x25519_build_k(client);
    assert_ssh_return_code(client, rc);
    assert_non_null(client->next_crypto->hybrid_shared_secret);
    assert_int_equal(ssh_string_len(client->next_crypto->hybrid_shared_secret),
                     SHA512_DIGEST_LEN);
    assert_memory_equal(
        ssh_string_data(client->next_crypto->hybrid_shared_secret),
        ssh_string_data(server->next_crypto->hybrid_shared_secret),
        SHA512_DIGEST_LEN);

    ssh_free(server);
    ssh_free(client);
}

static void assert_client_keygen_prng_failure(size_t fail_at_call,
                                              int fail_on_len)
{
    ssh_session session = NULL;
    unsigned char zero_privkey[SNTRUP761_SECRETKEY_SIZE] = {0};
    int rc;

    session = ssh_new();
    assert_non_null(session);

    reset_random_mock(fail_at_call, fail_on_len);
    rc = ssh_sntrup761x25519_init(session);
    assert_int_equal(rc, SSH_ERROR);
    assert_string_equal(ssh_get_error(session),
                        "Failed to generate sntrup761 key: PRNG failure");
    if (fail_at_call > 0) {
        assert_int_equal(g_random_calls, fail_at_call);
    } else if (fail_on_len == 191) {
        assert_true(g_random_calls >= 1523);
        assert_int_equal((g_random_calls - 1) % 761, 0);
    }
    assert_memory_equal(session->next_crypto->sntrup761_privkey,
                        zero_privkey,
                        sizeof(zero_privkey));

    ssh_free(session);
}

static void torture_sntrup761_client_prng_failure(void **state)
{
    (void)state;

    if (ssh_fips_mode()) {
        skip();
    }

    assert_client_keygen_prng_failure(1, 0);
    assert_client_keygen_prng_failure(762, 0);
    assert_client_keygen_prng_failure(1522, 0);
    assert_client_keygen_prng_failure(0, 191);
}

static void torture_sntrup761_server_prng_failure(void **state)
{
    static const size_t fail_calls[] = {1, 380, 760, 761};
    ssh_session client = NULL;
    size_t i;
    int rc;

    (void)state;

    if (ssh_fips_mode()) {
        skip();
    }

    client = ssh_new();
    assert_non_null(client);

    reset_random_mock(0, 0);
    rc = ssh_sntrup761x25519_init(client);
    assert_ssh_return_code(client, rc);

    for (i = 0; i < ARRAY_SIZE(fail_calls); i++) {
        ssh_session server = NULL;

        server = ssh_new();
        assert_non_null(server);
        server->server = 1;

        reset_random_mock(0, 0);
        rc = ssh_sntrup761x25519_init(server);
        assert_ssh_return_code(server, rc);

        memcpy(server->next_crypto->curve25519_client_pubkey,
               client->next_crypto->curve25519_client_pubkey,
               CURVE25519_PUBKEY_SIZE);
        memcpy(server->next_crypto->sntrup761_client_pubkey,
               client->next_crypto->sntrup761_client_pubkey,
               SNTRUP761_PUBLICKEY_SIZE);

        reset_random_mock(fail_calls[i], 0);
        rc = ssh_sntrup761x25519_build_k(server);
        assert_int_equal(rc, SSH_ERROR);
        assert_int_equal(g_random_calls, fail_calls[i]);
        assert_null(server->next_crypto->hybrid_shared_secret);

        ssh_free(server);
    }

    ssh_free(client);
}

int torture_run_tests(void)
{
    int rc;
    struct CMUnitTest tests[] = {
        cmocka_unit_test(torture_sntrup761_roundtrip),
        cmocka_unit_test(torture_sntrup761_client_prng_failure),
        cmocka_unit_test(torture_sntrup761_server_prng_failure),
    };

    ssh_init();
    torture_filter_tests(tests);
    rc = cmocka_run_group_tests(tests, NULL, NULL);
    ssh_finalize();

    return rc;
}
