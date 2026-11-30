/*
 * This file is part of the SSH Library
 *
 * Copyright (c) 2018 by Red Hat, Inc.
 *
 * Author: Anderson Toshiyuki Sasaki <ansasaki@redhat.com>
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
#include "libssh/sftp.h"

#define LIBSSH_STATIC

#include <errno.h>
#include <grp.h>
#include <pwd.h>
#include <sys/stat.h>
#include <sys/types.h>

#ifdef HAVE_VALGRIND_VALGRIND_H
#include <valgrind/valgrind.h>
#endif

#include "libssh/buffer.h"
#include "libssh/bytearray.h"
#include "libssh/libssh.h"
#include "libssh/priv.h"
#include "libssh/session.h"
#include "libssh/sftp_priv.h"
#include "torture.h"
#include "torture_key.h"

#include "test_server.h"
#include "default_cb.h"

#define TORTURE_KNOWN_HOSTS_FILE "libssh_torture_knownhosts"

#define TEST_INVALID_ID_1 99999
#define TEST_INVALID_ID_2 88888

const char template[] = "temp_dir_XXXXXX";

struct test_server_st {
    struct torture_state *state;
    struct server_state_st *ss;
    char *cwd;
    char *temp_dir;
};

void sftp_handle_session_cb(ssh_event event,
                            ssh_session session,
                            struct server_state_st *state);

static void free_test_server_state(void **state)
{
    struct test_server_st *tss = *state;

    torture_free_state(tss->state);
    SAFE_FREE(tss);
}

static int setup_default_server(void **state)
{
    struct torture_state *s = NULL;
    struct server_state_st *ss = NULL;
    struct test_server_st *tss = NULL;

    char ed25519_hostkey[1024] = {0};
    char rsa_hostkey[1024];
    char ecdsa_hostkey[1024];
    //char trusted_ca_pubkey[1024];

    char sshd_path[1024];
    char log_file[1024];
    int rc;

    char pid_str[1024];

    pid_t pid;

    assert_non_null(state);

    tss = (struct test_server_st*)calloc(1, sizeof(struct test_server_st));
    assert_non_null(tss);

    torture_setup_socket_dir((void **)&s);
    assert_non_null(s->socket_dir);

    /* Set the default interface for the server */
    setenv("SOCKET_WRAPPER_DEFAULT_IFACE", "10", 1);
    setenv("PAM_WRAPPER", "1", 1);

    snprintf(sshd_path,
             sizeof(sshd_path),
             "%s/sshd",
             s->socket_dir);

    rc = mkdir(sshd_path, 0755);
    assert_return_code(rc, errno);

    snprintf(log_file,
             sizeof(log_file),
             "%s/sshd/log",
             s->socket_dir);

    snprintf(ed25519_hostkey,
             sizeof(ed25519_hostkey),
             "%s/sshd/ssh_host_ed25519_key",
             s->socket_dir);
    torture_write_file(ed25519_hostkey,
                       torture_get_openssh_testkey(SSH_KEYTYPE_ED25519, 0));

    snprintf(rsa_hostkey,
             sizeof(rsa_hostkey),
             "%s/sshd/ssh_host_rsa_key",
             s->socket_dir);
    torture_write_file(rsa_hostkey, torture_get_testkey(SSH_KEYTYPE_RSA, 0));

    snprintf(ecdsa_hostkey,
             sizeof(ecdsa_hostkey),
             "%s/sshd/ssh_host_ecdsa_key",
             s->socket_dir);
    torture_write_file(ecdsa_hostkey,
                       torture_get_testkey(SSH_KEYTYPE_ECDSA_P521, 0));

    /* Create default server state */
    ss = (struct server_state_st *)calloc(1, sizeof(struct server_state_st));
    assert_non_null(ss);

    ss->address = strdup("127.0.0.10");
    assert_non_null(ss->address);

    ss->port = 22;

    ss->ecdsa_key = strdup(ecdsa_hostkey);
    assert_non_null(ss->ecdsa_key);

    ss->ed25519_key = strdup(ed25519_hostkey);
    assert_non_null(ss->ed25519_key);

    ss->rsa_key = strdup(rsa_hostkey);
    assert_non_null(ss->rsa_key);

    ss->host_key = NULL;

    /* Use default username and password (set in default_handle_session_cb) */
    ss->expected_username = NULL;
    ss->expected_password = NULL;

    /* not to mix up the client and server messages */
    ss->verbosity = torture_libssh_verbosity();
    ss->log_file = strdup(log_file);

    ss->auth_methods = SSH_AUTH_METHOD_PASSWORD | SSH_AUTH_METHOD_PUBLICKEY;

#ifdef WITH_PCAP
    ss->with_pcap = 1;
    ss->pcap_file = strdup(s->pcap_file);
    assert_non_null(ss->pcap_file);
#endif

    /* TODO make configurable */
    ss->max_tries = 3;
    ss->error = 0;

    tss->state = s;
    tss->ss = ss;

    /* Use the default session handling function */
    ss->handle_session = sftp_handle_session_cb;
    assert_non_null(ss->handle_session);

    /* Do not use global configuration */
    ss->parse_global_config = false;

    /* Start the server using the default values */
    pid = fork_run_server(ss, free_test_server_state, &tss);
    if (pid < 0) {
        fail();
    }

    snprintf(pid_str, sizeof(pid_str), "%d", pid);

    torture_write_file(s->srv_pidfile, (const char *)pid_str);

    setenv("SOCKET_WRAPPER_DEFAULT_IFACE", "21", 1);
    unsetenv("PAM_WRAPPER");

    /* Wait until the sshd is ready to accept connections */
    rc = torture_wait_for_daemon(5);
    assert_int_equal(rc, 0);

    *state = tss;

    return 0;
}

static int teardown_default_server(void **state)
{
    struct torture_state *s = NULL;
    struct server_state_st *ss = NULL;
    struct test_server_st *tss = NULL;

    tss = *state;
    assert_non_null(tss);

    s = tss->state;
    assert_non_null(s);

    ss = tss->ss;
    assert_non_null(ss);

    /* This function can be reused */
    torture_teardown_sshd_server((void **)&s);

    free_server_state(tss->ss);
    SAFE_FREE(tss->ss);
    SAFE_FREE(tss);

    return 0;
}

static int session_setup(void **state)
{
    struct test_server_st *tss = *state;
    struct torture_state *s = NULL;
    int verbosity = torture_libssh_verbosity();
    char template2[] = "/tmp/ssh_torture_XXXXXX";
    char *cwd = NULL;
    char *tmp_dir = NULL;
    char *p = NULL;
    bool b = false;
    int rc;

    assert_non_null(tss);

    /* Make sure we do not test the agent */
    unsetenv("SSH_AUTH_SOCK");

    cwd = torture_get_current_working_dir();
    assert_non_null(cwd);

    tmp_dir = torture_make_temp_dir(template);
    p = mkdtemp(template2);
    assert_non_null(p);
    assert_non_null(tmp_dir);

    tss->cwd = cwd;
    tss->temp_dir = tmp_dir;

    s = tss->state;
    assert_non_null(s);

    s->ssh.session = ssh_new();
    assert_non_null(s->ssh.session);

    s->ssh.tsftp = (struct torture_sftp*)calloc(1, sizeof(struct torture_sftp));
    assert_non_null(s->ssh.tsftp);
    s->ssh.tsftp->testdir = strdup(p);
    assert_non_null(s->ssh.tsftp->testdir);

    rc = ssh_options_set(s->ssh.session, SSH_OPTIONS_LOG_VERBOSITY, &verbosity);
    assert_ssh_return_code(s->ssh.session, rc);
    rc = ssh_options_set(s->ssh.session, SSH_OPTIONS_HOST, TORTURE_SSH_SERVER);
    assert_ssh_return_code(s->ssh.session, rc);
    /* Make sure no other configuration options from system will get used */
    rc = ssh_options_set(s->ssh.session, SSH_OPTIONS_PROCESS_CONFIG, &b);
    assert_ssh_return_code(s->ssh.session, rc);

    return 0;
}

static int session_setup_sftp(void **state)
{
    struct test_server_st *tss = *state;
    struct torture_state *s = NULL;
    struct torture_sftp *tsftp = NULL;
    ssh_session session = NULL;
    sftp_session sftp = NULL;
    int rc;

    assert_non_null(tss);

    rc = session_setup(state);
    assert_int_equal(rc, 0);

    s = tss->state;
    assert_non_null(s);

    session = s->ssh.session;
    assert_non_null(session);

    rc = ssh_options_set(session, SSH_OPTIONS_USER, SSHD_DEFAULT_USER);
    assert_int_equal(rc, SSH_OK);

    rc = ssh_connect(session);
    assert_int_equal(rc, SSH_OK);

    rc = ssh_userauth_none(session, NULL);
    /* This request should return a SSH_REQUEST_DENIED error */
    if (rc == SSH_AUTH_ERROR) {
        assert_int_equal(ssh_get_error_code(session), SSH_REQUEST_DENIED);
    }
    rc = ssh_userauth_list(session, NULL);
    assert_true(rc & SSH_AUTH_METHOD_PASSWORD);

    rc = ssh_userauth_password(session, NULL, SSHD_DEFAULT_PASSWORD);
    assert_int_equal(rc, SSH_AUTH_SUCCESS);

    ssh_get_issue_banner(session);

    /* init sftp session */
    tsftp = s->ssh.tsftp;

    sftp = sftp_new(session);
    assert_non_null(sftp);
    tsftp->sftp = sftp;

    rc = sftp_init(sftp);
    assert_int_equal(rc, SSH_OK);

    return 0;
}

static int session_teardown(void **state)
{
    struct test_server_st *tss = *state;
    struct torture_state *s = NULL;
    int rc = 0;

    assert_non_null(tss);

    s = tss->state;
    assert_non_null(s);

    SAFE_FREE(s->ssh.tsftp->testdir);
    sftp_free(s->ssh.tsftp->sftp);
    SAFE_FREE(s->ssh.tsftp);

    ssh_disconnect(s->ssh.session);
    ssh_free(s->ssh.session);

    rc = torture_change_dir(tss->cwd);
    assert_int_equal(rc, 0);

    rc = torture_rmdirs(tss->temp_dir);
    assert_int_equal(rc, 0);

    SAFE_FREE(tss->temp_dir);
    SAFE_FREE(tss->cwd);

    return 0;
}

static void torture_server_establish_sftp(void **state)
{
    struct test_server_st *tss = *state;
    struct torture_state *s = NULL;
    struct torture_sftp *tsftp = NULL;
    ssh_session session = NULL;
    sftp_session sftp = NULL;
    int rc;

    assert_non_null(tss);

    s = tss->state;
    assert_non_null(s);

    session = s->ssh.session;
    assert_non_null(session);

    /* TODO: implement proper pam authentication in callback */
    /* Using the default user for the server */
    rc = ssh_options_set(session, SSH_OPTIONS_USER, SSHD_DEFAULT_USER);
    assert_int_equal(rc, SSH_OK);

    rc = ssh_connect(session);
    assert_int_equal(rc, SSH_OK);

    rc = ssh_userauth_none(session, NULL);
    /* This request should return a SSH_REQUEST_DENIED error */
    if (rc == SSH_AUTH_ERROR) {
        assert_int_equal(ssh_get_error_code(session), SSH_REQUEST_DENIED);
    }
    rc = ssh_userauth_list(session, NULL);
    assert_true(rc & SSH_AUTH_METHOD_PASSWORD);

    /* TODO: implement proper pam authentication in callback */
    /* Using the default password for the server */
    rc = ssh_userauth_password(session, NULL, SSHD_DEFAULT_PASSWORD);
    assert_int_equal(rc, SSH_AUTH_SUCCESS);

    ssh_get_issue_banner(session);

    /* init sftp session */
    tsftp = s->ssh.tsftp;

    printf("in establish before sftp_new\n");
    sftp = sftp_new(session);
    assert_non_null(sftp);

    rc = sftp_init(sftp);
    assert_int_equal(rc, SSH_OK);

    tsftp->sftp = sftp;
}

static void torture_server_test_sftp_function(void **state)
{
    struct test_server_st *tss = *state;
    struct torture_state *s = NULL;
    struct torture_sftp *tsftp = NULL;
    ssh_session session = NULL;
    sftp_session sftp = NULL;
    int rc;
    char *rv_str = NULL;
    sftp_dir dir = NULL;

    char data[65535] = {0};
    sftp_file source = NULL;
    sftp_file to = NULL;
    int read_len;
    int write_len;

    assert_non_null(tss);

    s = tss->state;
    assert_non_null(s);

    session = s->ssh.session;
    assert_non_null(session);

    rc = ssh_options_set(session, SSH_OPTIONS_USER, SSHD_DEFAULT_USER);
    assert_int_equal(rc, SSH_OK);

    rc = ssh_connect(session);
    assert_int_equal(rc, SSH_OK);

    rc = ssh_userauth_none(session, NULL);
    /* This request should return a SSH_REQUEST_DENIED error */
    if (rc == SSH_AUTH_ERROR) {
        assert_int_equal(ssh_get_error_code(session), SSH_REQUEST_DENIED);
    }
    rc = ssh_userauth_list(session, NULL);
    assert_true(rc & SSH_AUTH_METHOD_PASSWORD);

    /* TODO: implement proper pam authentication in callback */
    /* Using the default password for the server */
    rc = ssh_userauth_password(session, NULL, SSHD_DEFAULT_PASSWORD);
    assert_int_equal(rc, SSH_AUTH_SUCCESS);

    /* init sftp session */
    tsftp = s->ssh.tsftp;
    sftp = sftp_new(session);
    assert_non_null(sftp);
    tsftp->sftp = sftp;

    rc = sftp_init(sftp);
    assert_int_equal(rc, SSH_OK);

    /* Assert some information about the connected session */
    assert_int_equal(sftp->server_version, LIBSFTP_VERSION);

    /* symbol link */
    rc = sftp_symlink(sftp, "/tmp/this_is_the_link", "/tmp/sftp_symlink_test");
    assert_int_equal(rc, SSH_OK);

    rv_str = sftp_readlink(sftp, "/tmp/sftp_symlink_test");
    assert_non_null(rv_str);
    ssh_string_free_char(rv_str);

    rc = sftp_unlink(sftp, "/tmp/sftp_symlink_test");
    assert_int_equal(rc, SSH_OK);

    /* open and close dir */
    dir = sftp_opendir(sftp, "./");
    assert_non_null(dir);

    rc = sftp_closedir(dir);
    assert_int_equal(rc, SSH_OK);

    /* file read and write */
    source = sftp_open(sftp, "/usr/bin/ssh", O_RDONLY, 0);
    assert_non_null(source);

    to = sftp_open(sftp, "ssh-copy", O_WRONLY | O_CREAT, 0700);
    assert_non_null(to);

    read_len = sftp_read(source, data, 4096);
    write_len = sftp_write(to, data, read_len);
    assert_int_equal(write_len, read_len);

    rc = sftp_close(source);
    assert_int_equal(rc, SSH_OK);

    rc = sftp_close(to);
    assert_int_equal(rc, SSH_OK);

    rc = sftp_unlink(sftp, "ssh-copy");
    assert_int_equal(rc, SSH_OK);
}

static void torture_server_sftp_init_repeat(void **state)
{
    struct test_server_st *tss = *state;
    struct torture_state *s = NULL;
    struct torture_sftp *tsftp = NULL;
    ssh_session session = NULL;
    sftp_session sftp = NULL;
    ssh_buffer buffer = NULL;
    sftp_packet packet = NULL;
    uint32_t version;
    int rc;

    assert_non_null(tss);

    s = tss->state;
    assert_non_null(s);

    session = s->ssh.session;
    assert_non_null(session);

    rc = ssh_options_set(session, SSH_OPTIONS_USER, SSHD_DEFAULT_USER);
    assert_int_equal(rc, SSH_OK);

    rc = ssh_connect(session);
    assert_int_equal(rc, SSH_OK);

    rc = ssh_userauth_none(session, NULL);
    /* This request should return a SSH_REQUEST_DENIED error */
    if (rc == SSH_AUTH_ERROR) {
        assert_int_equal(ssh_get_error_code(session), SSH_REQUEST_DENIED);
    }
    rc = ssh_userauth_list(session, NULL);
    assert_true(rc & SSH_AUTH_METHOD_PASSWORD);

    /* Using the default password for the server */
    rc = ssh_userauth_password(session, NULL, SSHD_DEFAULT_PASSWORD);
    assert_int_equal(rc, SSH_AUTH_SUCCESS);

    /* init sftp session */
    tsftp = s->ssh.tsftp;
    sftp = sftp_new(session);
    assert_non_null(sftp);
    tsftp->sftp = sftp;

    buffer = ssh_buffer_new();
    assert_non_null(buffer);

    /* send one version N-1 */
    rc = ssh_buffer_pack(buffer, "d", LIBSFTP_VERSION - 1);
    assert_int_equal(rc, SSH_OK);
    rc = sftp_packet_write(sftp, SSH_FXP_INIT, buffer);
    SSH_BUFFER_FREE(buffer);
    assert_int_equal(rc, 9);

    packet = sftp_packet_read(sftp);
    assert_non_null(packet);
    assert_int_equal(packet->type, SSH_FXP_VERSION);

    /* Make sure we get the expected version N-1 */
    rc = ssh_buffer_unpack(packet->payload, "d", &version);
    assert_int_equal(rc, SSH_OK);
    assert_int_equal(version, LIBSFTP_VERSION - 1);

    /* Repeated INIT will fail on server */
    rc = sftp_init(sftp);
    assert_int_equal(rc, SSH_ERROR);
}

static void torture_server_sftp_open_read_write(void **state)
{
    struct test_server_st *tss = *state;
    struct torture_state *s = NULL;
    struct torture_sftp *tsftp = NULL;
    sftp_session sftp = NULL;
    ssh_session session = NULL;
    sftp_attributes a = NULL;
    sftp_file new_file = NULL;
    char tmp_file[PATH_MAX] = {0};
    char data[10] = "0123456789";
    char read_data[10] = {0};
    struct stat sb;
    int rc, write_len, read_len;

    assert_non_null(tss);

    s = tss->state;
    assert_non_null(s);

    session = s->ssh.session;
    assert_non_null(session);

    tsftp = s->ssh.tsftp;
    assert_non_null(tsftp);

    sftp = tsftp->sftp;
    assert_non_null(sftp);

    snprintf(tmp_file, sizeof(tmp_file), "%s/newfile", tss->temp_dir);

    /*
     * Create a new file
     */
    new_file = sftp_open(sftp, tmp_file, O_WRONLY | O_CREAT, 0751);
    assert_non_null(new_file);

    /* Write should work ok */
    write_len = sftp_write(new_file, data, sizeof(data));
    assert_int_equal(write_len, sizeof(data));

    /* Reading should fail */
    read_len = sftp_read(new_file, read_data, sizeof(read_data));
    assert_int_equal(read_len, SSH_ERROR);

    rc = sftp_close(new_file);
    assert_ssh_return_code(session, rc);

    /* Verify locally the mode is correct */
    rc = stat(tmp_file, &sb);
    assert_int_equal(rc, 0);
    assert_int_equal(sb.st_mode, S_IFREG | 0751);
    assert_int_equal(sb.st_size, sizeof(data)); /* 10b written */

    /* Remote stat */
    a = sftp_stat(sftp, tmp_file);
    assert_non_null(a);
    assert_int_equal(a->permissions, S_IFREG | 0751);
    assert_int_equal(a->size, sizeof(data)); /* 10b written */
    assert_int_equal(a->type, SSH_FILEXFER_TYPE_REGULAR);
    sftp_attributes_free(a);

    /*
     * Now that file exists and contains some data, lets try O_TRUNC,
     * mode is ignored
     */
    new_file = sftp_open(sftp, tmp_file, O_WRONLY | O_TRUNC, 0);
    assert_non_null(new_file);

    /* Verify that the existing data in the file has been truncated */
    a = sftp_stat(sftp, tmp_file);
    assert_non_null(a);
    assert_int_equal(a->size, 0); /* No content due to truncation */
    sftp_attributes_free(a);

    /* Write should work ok */
    write_len = sftp_write(new_file, data, sizeof(data));
    assert_int_equal(write_len, sizeof(data));

    /* Reading should fail */
    read_len = sftp_read(new_file, read_data, sizeof(read_data));
    assert_int_equal(read_len, SSH_ERROR);

    rc = sftp_close(new_file);
    assert_ssh_return_code(session, rc);

    /*
     * Now, lets try O_APPEND, mode is ignored
     */
    new_file = sftp_open(sftp, tmp_file, O_WRONLY | O_APPEND, 0);
    assert_non_null(new_file);

    /* fstat works on the open handle */
    a = sftp_fstat(new_file);
    assert_non_null(a);
    assert_int_equal(a->permissions, S_IFREG | 0751);
    assert_int_equal(a->size, sizeof(data));
    assert_int_equal(a->type, SSH_FILEXFER_TYPE_REGULAR);
    sftp_attributes_free(a);

    /* Write should work ok */
    write_len = sftp_write(new_file, data, sizeof(data));
    assert_int_equal(write_len, sizeof(data));

    /* Reading should fail */
    read_len = sftp_read(new_file, read_data, sizeof(read_data));
    assert_int_equal(read_len, SSH_ERROR);

    rc = sftp_close(new_file);
    assert_ssh_return_code(session, rc);

    /*
     * Now, lets try read+write, mode is ignored
     */
    new_file = sftp_open(sftp, tmp_file, O_RDWR, 0);
    assert_non_null(new_file);

    /* Reading should work */
    read_len = sftp_read(new_file, read_data, sizeof(read_data));
    assert_int_equal(read_len, sizeof(read_data));
    assert_int_equal(sizeof(read_data), sizeof(data)); /* sanity */
    assert_memory_equal(read_data, data, sizeof(data));

    rc = sftp_seek(new_file, 20);
    assert_ssh_return_code(session, rc);

    /* Write should work also ok */
    write_len = sftp_write(new_file, data, sizeof(data));
    assert_int_equal(write_len, sizeof(data));

    rc = sftp_close(new_file);
    assert_ssh_return_code(session, rc);

    /* Remove the file */
    rc = sftp_unlink(sftp, tmp_file);
    assert_ssh_return_code(session, rc);

    /* again: the file does not exist anymore so we should fail now */
    rc = sftp_unlink(sftp, tmp_file);
    assert_int_equal(rc, SSH_ERROR);

    /*
     * Now, lets try read+write+create
     */
    new_file = sftp_open(sftp, tmp_file, O_RDWR | O_CREAT, 0700);
    assert_non_null(new_file);

    /* Reading should not fail but return no data */
    read_len = sftp_read(new_file, read_data, sizeof(read_data));
    assert_int_equal(read_len, 0);

    rc = sftp_close(new_file);
    assert_ssh_return_code(session, rc);

    /* be nice */
    rc = sftp_unlink(sftp, tmp_file);
    assert_ssh_return_code(session, rc);

    /* null flags should be invalid */
    /* but there is no way in libssh client to force null flags so skip this
    new_file = sftp_open(sftp, tmp_file, 0, 0700);
    assert_null(new_file);
    */

    /* Only O_CREAT is invalid on file which does not exist. Read is implicit */
    new_file = sftp_open(sftp, tmp_file, O_CREAT, 0700);
    assert_null(new_file);
}

static void torture_server_sftp_mkdir(void **state)
{
    struct test_server_st *tss = *state;
    struct torture_state *s = NULL;
    struct torture_sftp *tsftp = NULL;
    sftp_session sftp = NULL;
    ssh_session session = NULL;
    sftp_file new_file = NULL;
    char tmp_dir[PATH_MAX] = {0};
    char tmp_file[PATH_MAX] = {0};
    sftp_attributes a = NULL;
    struct stat sb;
    int rc;

    assert_non_null(tss);

    s = tss->state;
    assert_non_null(s);

    session = s->ssh.session;
    assert_non_null(session);

    tsftp = s->ssh.tsftp;
    assert_non_null(tsftp);

    sftp = tsftp->sftp;
    assert_non_null(sftp);

    snprintf(tmp_dir, sizeof(tmp_dir), "%s/newdir", tss->temp_dir);

    /* create a test dir */
    rc = sftp_mkdir(sftp, tmp_dir, 0751);
    assert_ssh_return_code(session, rc);

    /* try the same path again -- we should get an error */
    rc = sftp_mkdir(sftp, tmp_dir, 0751);
    assert_int_equal(rc, SSH_ERROR);

    /* Verify locally the mode is correct */
    rc = stat(tmp_dir, &sb);
    assert_int_equal(rc, 0);
    assert_int_equal(sb.st_mode, S_IFDIR | 0751);

    /* Remote stat */
    a = sftp_stat(sftp, tmp_dir);
    assert_non_null(a);
    assert_int_equal(a->permissions, S_IFDIR | 0751);
    assert_int_equal(a->type, SSH_FILEXFER_TYPE_DIRECTORY);
    sftp_attributes_free(a);

    snprintf(tmp_file, sizeof(tmp_file), "%s/newdir/newfile", tss->temp_dir);

    /* create a file in there */
    new_file = sftp_open(sftp, tmp_file, O_WRONLY | O_CREAT, 0700);
    assert_non_null(new_file);
    rc = sftp_close(new_file);
    assert_ssh_return_code(session, rc);

    /* remove of non-empty directory fails */
    rc = sftp_rmdir(sftp, tmp_dir);
    assert_int_equal(rc, SSH_ERROR);

    /* Unlink can not remove directory either */
    rc = sftp_unlink(sftp, tmp_dir);
    assert_int_equal(rc, SSH_ERROR);

    /* Remove the file */
    rc = sftp_unlink(sftp, tmp_file);
    assert_int_equal(rc, SSH_OK);

    /* Now it should work */
    rc = sftp_rmdir(sftp, tmp_dir);
    assert_ssh_return_code(session, rc);
}

static void torture_server_sftp_realpath(void **state)
{
    struct test_server_st *tss = *state;
    struct torture_state *s = NULL;
    struct torture_sftp *tsftp = NULL;
    sftp_session sftp = NULL;
    ssh_session session = NULL;
    char path[PATH_MAX] = {0};
    char exp_path[PATH_MAX] = {0};
    char *new_path = NULL;

    assert_non_null(tss);

    s = tss->state;
    assert_non_null(s);

    session = s->ssh.session;
    assert_non_null(session);

    tsftp = s->ssh.tsftp;
    assert_non_null(tsftp);

    sftp = tsftp->sftp;
    assert_non_null(sftp);

    /* first try with the empty string, which should be equivalent to CWD */
    new_path = sftp_canonicalize_path(sftp, path);
    assert_non_null(new_path);
    assert_string_equal(new_path, tss->cwd);
    ssh_string_free_char(new_path);

    /* now, lets try some more complicated paths relative to the CWD */
    snprintf(path, sizeof(path), "%s/.././%s",
             tss->temp_dir, tss->temp_dir);
    new_path = sftp_canonicalize_path(sftp, path);
    assert_non_null(new_path);
    snprintf(exp_path, sizeof(exp_path), "%s/%s",
             tss->cwd, tss->temp_dir);
    assert_string_equal(new_path, exp_path);
    ssh_string_free_char(new_path);

    /* and this one does not exists, which is an error */
    snprintf(path, sizeof(path), "%s/.././%s/nodir",
             tss->temp_dir, tss->temp_dir);
    new_path = sftp_canonicalize_path(sftp, path);
    assert_null(new_path);
    ssh_string_free_char(new_path);

    /* failed realpath above must not tear down the SFTP session */
    new_path = sftp_canonicalize_path(sftp, tss->temp_dir);
    assert_non_null(new_path);
    ssh_string_free_char(new_path);
}

static void torture_server_sftp_symlink(void **state)
{
    struct test_server_st *tss = *state;
    struct torture_state *s = NULL;
    struct torture_sftp *tsftp = NULL;
    sftp_session sftp = NULL;
    ssh_session session = NULL;
    sftp_file new_file = NULL;
    char tmp_dir[PATH_MAX] = {0};
    char tmp_file[PATH_MAX] = {0};
    char path[PATH_MAX] = {0};
    char abs_path[PATH_MAX] = {0};
    char data[42] = "012345678901234567890123456789012345678901";
    char *new_path = NULL;
    sftp_attributes a = NULL;
    sftp_dir dir = NULL;
    int write_len, num_files = 0;
    int rc;

    assert_non_null(tss);

    s = tss->state;
    assert_non_null(s);

    session = s->ssh.session;
    assert_non_null(session);

    tsftp = s->ssh.tsftp;
    assert_non_null(tsftp);

    sftp = tsftp->sftp;
    assert_non_null(sftp);

    /* create a test dir */
    snprintf(tmp_dir, sizeof(tmp_dir), "%s/newdir", tss->temp_dir);
    rc = sftp_mkdir(sftp, tmp_dir, 0751);
    assert_ssh_return_code(session, rc);

    /* create a file in there */
    snprintf(tmp_file, sizeof(tmp_file), "%s/%s/newdir/newfile",
             tss->cwd, tss->temp_dir);
    new_file = sftp_open(sftp, tmp_file, O_WRONLY | O_CREAT, 0700);
    assert_non_null(new_file);
    write_len = sftp_write(new_file, data, sizeof(data));
    assert_int_equal(write_len, sizeof(data));
    rc = sftp_close(new_file);
    assert_ssh_return_code(session, rc);

    /* now, lets create a (relative) symlink to the new file */
    snprintf(path, sizeof(path), "%s/newdir/linkname", tss->temp_dir);
    rc = sftp_symlink(sftp, tmp_file, path);
    assert_ssh_return_code(session, rc);

    /* when the destination exists, it should fail */
    rc = sftp_symlink(sftp, tmp_dir, tmp_file);
    assert_int_equal(rc, SSH_ERROR);

    /* now, there are different versions of stat that follow symlinks or not */
    /* lstat should not follow the symlink and show information about the link
     * itself */
    a = sftp_lstat(sftp, path);
    assert_non_null(a);
    assert_int_not_equal(a->size, sizeof(data));
    assert_int_equal(a->type, SSH_FILEXFER_TYPE_SYMLINK);
    sftp_attributes_free(a);

    /* readlink should give us more information about the target of the symlink
     */
    new_path = sftp_readlink(sftp, path);
    assert_non_null(new_path);
    snprintf(abs_path, sizeof(abs_path), "%s/%s/newdir/newfile",
             tss->cwd, tss->temp_dir);
    assert_string_equal(new_path, abs_path);
    ssh_string_free_char(new_path);

    /* stat should follow the symlink and show information about the link
     * target */
    a = sftp_stat(sftp, path);
    assert_non_null(a);
    assert_int_equal(a->size, sizeof(data));
    assert_int_equal(a->permissions, S_IFREG | 0700);
    assert_int_equal(a->type, SSH_FILEXFER_TYPE_REGULAR);
    sftp_attributes_free(a);

    /* on non-existing path, they fail */
    a = sftp_lstat(sftp, "non-existing");
    assert_null(a);
    a = sftp_stat(sftp, "non-existing");
    assert_null(a);

    /**** readdir ****/
    dir = sftp_opendir(sftp, tmp_dir);
    assert_non_null(dir);
    while ((a = sftp_readdir(sftp, dir))) {
        if (strcmp(a->name, ".") != 0 &&
            strcmp(a->name, "..") != 0 &&
            strcmp(a->name, "newfile") != 0 &&
            strcmp(a->name, "linkname") != 0) {
            /* There is a file we did not create */
            assert_true(false);
        }

        num_files++;
        sftp_attributes_free(a);
    }
    assert_int_equal(num_files, 4);
    rc = sftp_dir_eof(dir);
    assert_int_equal(rc, 1);
    rc = sftp_closedir(dir);
    assert_ssh_return_code(session, rc);

    /* now, remove the target of the link, the stat should not handle that,
     * while lstat should keep working */
    rc = sftp_unlink(sftp, tmp_file);
    assert_int_equal(rc, SSH_OK);

    a = sftp_lstat(sftp, path);
    assert_non_null(a);
    assert_int_not_equal(a->size, sizeof(data));
    sftp_attributes_free(a);

    a = sftp_stat(sftp, path);
    assert_null(a);

    /* readlink works ok on broken symlinks */
    new_path = sftp_readlink(sftp, path);
    assert_non_null(new_path);
    snprintf(abs_path, sizeof(abs_path), "%s/%s/newdir/newfile",
             tss->cwd, tss->temp_dir);
    assert_string_equal(new_path, abs_path);
    ssh_string_free_char(new_path);

    /* readlink should fail on directories */
    new_path = sftp_readlink(sftp, tmp_dir);
    assert_null(new_path);
    /* readlink should fail on or on non-existing files */
    new_path = sftp_readlink(sftp, tmp_file);
    assert_null(new_path);

    /* Clean up symlink */
    rc = sftp_unlink(sftp, path);
    assert_int_equal(rc, SSH_OK);
    /* Clean up temporary directory */
    rc = sftp_rmdir(sftp, tmp_dir);
    assert_int_equal(rc, SSH_OK);
}

static void torture_server_sftp_extended(void **state)
{
    struct test_server_st *tss = *state;
    struct torture_state *s = NULL;
    struct torture_sftp *tsftp = NULL;
    sftp_session sftp = NULL;
    ssh_session session = NULL;
    sftp_file new_file = NULL;
    char tmp_dir[PATH_MAX] = {0};
    char tmp_file[PATH_MAX] = {0};
    sftp_statvfs_t st = NULL;
    int rc;

    assert_non_null(tss);

    s = tss->state;
    assert_non_null(s);

    session = s->ssh.session;
    assert_non_null(session);

    tsftp = s->ssh.tsftp;
    assert_non_null(tsftp);

    sftp = tsftp->sftp;
    assert_non_null(sftp);

    /* create a test dir */
    snprintf(tmp_dir, sizeof(tmp_dir), "%s/newdir", tss->temp_dir);
    rc = sftp_mkdir(sftp, tmp_dir, 0751);
    assert_ssh_return_code(session, rc);

    /* create a file in there */
    snprintf(tmp_file, sizeof(tmp_file), "%s/%s/newdir/newfile",
             tss->cwd, tss->temp_dir);
    new_file = sftp_open(sftp, tmp_file, O_WRONLY | O_CREAT, 0700);
    assert_non_null(new_file);

    /* extended fstatvsf is not advertised nor supported now but calling this
     * message will keep hanging the server. The extension protocol says that
     * the clients can not request extension that are not supported by the
     * server so before doing this, we should use sftp_extension_supported()
     * anyway */
    /* st = sftp_fstatvfs(new_file);
    assert_null(st); */

    /* close */
    rc = sftp_close(new_file);
    assert_ssh_return_code(session, rc);

    /* extended statvsf */
    st = sftp_statvfs(sftp, tmp_file);
    assert_non_null(st);
    /* probably hard to check more */
    sftp_statvfs_free(st);

    /* Clean up temporary directory */
    rc = sftp_unlink(sftp, tmp_file);
    assert_int_equal(rc, SSH_OK);
    rc = sftp_rmdir(sftp, tmp_dir);
    assert_int_equal(rc, SSH_OK);
}

static void
torture_server_sftp_setstat(void **state)
{

    char name[128] = {0};
    char data[10] = "0123456789";
    int rc;
    size_t len;
    int atime = 10676, mtime = 13467;
    mode_t mode = S_IRUSR | S_IWUSR | S_IRGRP;

    struct passwd *pwd = NULL;
    struct test_server_st *tss = *state;
    struct torture_state *s = NULL;
    struct torture_sftp *tsftp = NULL;
    struct sftp_attributes_struct attr;
    sftp_attributes tmp_attr = NULL;

    sftp_session sftp = NULL;
    ssh_session session = NULL;
    sftp_file new_file = NULL;

    pwd = getpwnam("alice");
    assert_non_null(pwd);

    assert_non_null(tss);

    s = tss->state;
    assert_non_null(s);

    session = s->ssh.session;
    assert_non_null(session);

    tsftp = s->ssh.tsftp;
    assert_non_null(tsftp);

    sftp = tsftp->sftp;
    assert_non_null(sftp);
    assert_non_null(tsftp->testdir);
    snprintf(name, sizeof(name), "%s/server_setstat_test", tsftp->testdir);
    new_file = sftp_open(sftp, name, O_WRONLY | O_CREAT, 0700);
    assert_non_null(new_file);
    len = sftp_write(new_file, data, sizeof(data));
    assert_int_equal(len, sizeof(data));
    rc = sftp_close(new_file);
    assert_int_equal(rc, SSH_OK);

    ZERO_STRUCT(attr);
    attr.flags = SSH_FILEXFER_ATTR_SIZE | SSH_FILEXFER_ATTR_PERMISSIONS |
                 SSH_FILEXFER_ATTR_UIDGID | SSH_FILEXFER_ATTR_ACMODTIME;

    attr.size = len;
    attr.uid = pwd->pw_uid;
    attr.gid = pwd->pw_gid;
    attr.permissions = mode;
    attr.atime = atime;
    attr.mtime = mtime;

    rc = sftp_setstat(sftp, name, &attr);
    assert_int_equal(rc, SSH_OK);

    assert_int_equal(rc, SSH_OK);

    tmp_attr = sftp_stat(sftp, name);
    assert_non_null(tmp_attr);

    assert_int_equal(tmp_attr->uid, pwd->pw_uid);
    assert_int_equal(tmp_attr->gid, pwd->pw_gid);

    assert_int_equal(len, tmp_attr->size);
    assert_int_equal(tmp_attr->permissions & ACCESSPERMS, mode);
    assert_int_equal(tmp_attr->mtime, mtime);
    assert_int_equal(tmp_attr->atime, atime);
    sftp_attributes_free(tmp_attr);

    /* The permissions may carry the file type bits, as in the attributes the
     * server sends. */
    attr.flags = SSH_FILEXFER_ATTR_PERMISSIONS;
    attr.permissions = S_IFREG | 0750;
    rc = sftp_setstat(sftp, name, &attr);
    assert_int_equal(rc, SSH_OK);

    tmp_attr = sftp_stat(sftp, name);
    assert_non_null(tmp_attr);
    assert_int_equal(tmp_attr->permissions, S_IFREG | 0750);

    /*negative tests*/
    rc = sftp_setstat(sftp, "not existing", &attr);
    assert_int_equal(rc, SSH_ERROR);
    sftp_unlink(sftp, name);
    sftp_attributes_free(tmp_attr);
}

static void
torture_server_sftp_readdir(void **state)
{

    char name[128] = {0};
    char data[10] = "0123456789";
    int rc;
    size_t len;
    int atime = 10676, mtime = 13467;
    mode_t mode = S_IRUSR | S_IWUSR | S_IRGRP;
    int num_files = 0;
    sftp_dir dir;
    sftp_attributes a = NULL;

    struct passwd *pwd = NULL;
    struct test_server_st *tss = *state;
    struct torture_state *s = NULL;
    struct torture_sftp *tsftp = NULL;
    struct sftp_attributes_struct attr;

    sftp_session sftp = NULL;
    ssh_session session = NULL;
    sftp_file new_file = NULL;

    pwd = getpwnam("alice");
    assert_non_null(pwd);

    assert_non_null(tss);

    s = tss->state;
    assert_non_null(s);

    session = s->ssh.session;
    assert_non_null(session);

    tsftp = s->ssh.tsftp;
    assert_non_null(tsftp);

    sftp = tsftp->sftp;
    assert_non_null(sftp);
    assert_non_null(tsftp->testdir);
    snprintf(name, sizeof(name), "%s/server_setstat_test", tsftp->testdir);
    new_file = sftp_open(sftp, name, O_WRONLY | O_CREAT, 0700);
    assert_non_null(new_file);
    len = sftp_write(new_file, data, sizeof(data));
    assert_int_equal(len, sizeof(data));
    rc = sftp_close(new_file);
    assert_int_equal(rc, SSH_OK);

    ZERO_STRUCT(attr);
    attr.flags = SSH_FILEXFER_ATTR_SIZE | SSH_FILEXFER_ATTR_PERMISSIONS |
                 SSH_FILEXFER_ATTR_UIDGID | SSH_FILEXFER_ATTR_ACMODTIME;

    attr.size = len;
    attr.uid = pwd->pw_uid;
    attr.gid = pwd->pw_gid;
    attr.permissions = mode;
    attr.atime = atime;
    attr.mtime = mtime;

    rc = sftp_setstat(sftp, name, &attr);
    assert_int_equal(rc, SSH_OK);

    dir = sftp_opendir(sftp, tsftp->testdir);
    assert_non_null(dir);
    while ((a = sftp_readdir(sftp, dir))) {
        if (strcmp(a->name, "server_setstat_test") == 0) {
            /* verify long name is in the expected format */
            assert_string_equal(a->longname,
                "-rw-r-----   1 5001 9000 10 Jan  1 03:44:27 1970 server_setstat_test");
        } else if (strcmp(a->name, ".") != 0 &&
            strcmp(a->name, "..") != 0) {
            /* There is a file we did not create */
            assert_true(false);
        }

        num_files++;
        sftp_attributes_free(a);
    }
    assert_int_equal(num_files, 3);
    rc = sftp_dir_eof(dir);
    assert_int_equal(rc, 1);
    rc = sftp_closedir(dir);
    assert_ssh_return_code(session, rc);
}

static void torture_server_sftp_readdir_lstat_failure(void **state)
{
    struct test_server_st *tss = *state;
    struct torture_state *s = NULL;
    struct torture_sftp *tsftp = NULL;
    sftp_session sftp = NULL;
    ssh_session session = NULL;
    sftp_file new_file = NULL;
    sftp_dir dir = NULL;
    sftp_attributes a = NULL;
    char tmp_dir[PATH_MAX] = {0};
    char tmp_file[PATH_MAX] = {0};
    char link_path[PATH_MAX] = {0};
    int num_files = 0;
    int rc;

    assert_non_null(tss);

    s = tss->state;
    assert_non_null(s);

    session = s->ssh.session;
    assert_non_null(session);

    tsftp = s->ssh.tsftp;
    assert_non_null(tsftp);

    sftp = tsftp->sftp;
    assert_non_null(sftp);

    snprintf(tmp_dir,
             sizeof(tmp_dir),
             "%s/%s/readdir_dir",
             tss->cwd,
             tss->temp_dir);
    rc = sftp_mkdir(sftp, tmp_dir, 0751);
    assert_ssh_return_code(session, rc);

    rc = snprintf(tmp_file, sizeof(tmp_file), "%s/readdir_file", tmp_dir);
    assert_true(rc > 0 && rc < (int)sizeof(tmp_file));
    new_file = sftp_open(sftp, tmp_file, O_WRONLY | O_CREAT, 0700);
    assert_non_null(new_file);
    rc = sftp_close(new_file);
    assert_ssh_return_code(session, rc);

    /* Open the directory through a symlink and remove the symlink, so the
     * entries are still listed but can not be looked up by their path */
    snprintf(link_path,
             sizeof(link_path),
             "%s/%s/readdir_link",
             tss->cwd,
             tss->temp_dir);
    rc = sftp_symlink(sftp, tmp_dir, link_path);
    assert_ssh_return_code(session, rc);

    dir = sftp_opendir(sftp, link_path);
    assert_non_null(dir);

    rc = sftp_unlink(sftp, link_path);
    assert_int_equal(rc, SSH_OK);

    while ((a = sftp_readdir(sftp, dir))) {
        if (strcmp(a->name, "readdir_file") == 0) {
            assert_int_equal(a->flags, 0);
            assert_string_equal(
                a->longname,
                "----------   0 0 0 0 Jan  1 00:00:00 1970 readdir_file");
        } else if (strcmp(a->name, ".") != 0 && strcmp(a->name, "..") != 0) {
            /* There is a file we did not create */
            assert_true(false);
        }

        num_files++;
        sftp_attributes_free(a);
    }
    assert_int_equal(num_files, 3);
    rc = sftp_dir_eof(dir);
    assert_int_equal(rc, 1);
    rc = sftp_closedir(dir);
    assert_ssh_return_code(session, rc);

    rc = sftp_unlink(sftp, tmp_file);
    assert_int_equal(rc, SSH_OK);
    rc = sftp_rmdir(sftp, tmp_dir);
    assert_int_equal(rc, SSH_OK);
}

/* The max number of handles is 256 in sftpserver.h -- keep in sync! */
#define SFTP_HANDLES 256
static void torture_server_sftp_handles_exhaustion(void **state)
{
    struct test_server_st *tss = *state;
    struct torture_state *s = NULL;
    struct torture_sftp *tsftp = NULL;
    char name[128] = {0};
    sftp_file handle = NULL, handles[SFTP_HANDLES] = {0};
    sftp_session sftp = NULL;
    int rc;

    assert_non_null(tss);

    s = tss->state;
    assert_non_null(s);

    tsftp = s->ssh.tsftp;
    assert_non_null(tsftp);

    sftp = tsftp->sftp;
    assert_non_null(sftp);

    /* Occupy all handles */
    for (int i = 0; i < SFTP_HANDLES; i++) {
        snprintf(name, sizeof(name), "%s/fn%d", tsftp->testdir, i);
        handles[i] = sftp_open(sftp, name, O_WRONLY | O_CREAT, 0700);
        assert_non_null(handles[i]);
    }

    /* Next handle should fail, but not crash or OOB */
    snprintf(name, sizeof(name), "%s/failfn", tsftp->testdir);
    handle = sftp_open(sftp, name, O_WRONLY | O_CREAT, 0700);
    assert_null(handle);

    /* cleanup */
    for (int i = 0; i < SFTP_HANDLES; i++) {
        snprintf(name, sizeof(name), "%s/fn%d", tsftp->testdir, i);
        rc = sftp_close(handles[i]);
        assert_int_equal(rc, SSH_OK);
    }
}

static void torture_server_sftp_opendir_handles_exhaustion(void **state)
{
    struct test_server_st *tss = *state;
    struct torture_state *s = NULL;
    struct torture_sftp *tsftp = NULL;
    char name[128] = {0};
    sftp_file handles[SFTP_HANDLES] = {0};
    sftp_dir dir = NULL;
    sftp_session sftp = NULL;
    int rc;

    assert_non_null(tss);

    s = tss->state;
    assert_non_null(s);

    tsftp = s->ssh.tsftp;
    assert_non_null(tsftp);

    sftp = tsftp->sftp;
    assert_non_null(sftp);

    /* Occupy all handles with files */
    for (int i = 0; i < SFTP_HANDLES; i++) {
        snprintf(name, sizeof(name), "%s/fn%d", tsftp->testdir, i);
        handles[i] = sftp_open(sftp, name, O_WRONLY | O_CREAT, 0700);
        assert_non_null(handles[i]);
    }

    /* Opening a directory should fail gracefully without leaking h->name */
    dir = sftp_opendir(sftp, tsftp->testdir);
    assert_null(dir);

    /* cleanup */
    for (int i = 0; i < SFTP_HANDLES; i++) {
        rc = sftp_close(handles[i]);
        assert_int_equal(rc, SSH_OK);
    }
}

static void torture_server_sftp_handle_overrun(void **state)
{
    struct test_server_st *tss = *state;
    struct torture_state *s = NULL;
    struct torture_sftp *tsftp = NULL;
    char name[128] = {0};
    sftp_session sftp = NULL;
    sftp_file handle = NULL;
    ssh_buffer buffer = NULL;
    uint32_t id, bad_handle = SFTP_HANDLES, bad_handle_len = 4;
    sftp_message msg = NULL;
    sftp_status_message status = NULL;
    int rc;

    assert_non_null(tss);

    s = tss->state;
    assert_non_null(s);

    tsftp = s->ssh.tsftp;
    assert_non_null(tsftp);

    sftp = tsftp->sftp;
    assert_non_null(sftp);

    /* Initialize the sftp handles by opening first file */
    snprintf(name, sizeof(name), "%s/file", tsftp->testdir);
    handle = sftp_open(sftp, name, O_WRONLY | O_CREAT, 0700);
    assert_non_null(handle);

    rc = sftp_close(handle);
    assert_int_equal(rc, SSH_OK);

    /* Craft an malicious SFTP packet trying to access handle 256
     * (SFTP_HANDLES) */
    buffer = ssh_buffer_new();
    assert_non_null(buffer);

    rc = sftp_get_new_id(sftp, &id);
    assert_int_equal(rc, SSH_OK);

    rc = ssh_buffer_pack(buffer,
                         "ddPqd",
                         id,
                         (uint32_t)bad_handle_len,
                         (size_t)bad_handle_len,
                         &bad_handle, /* a 32b int as ssh_string */
                         (uint64_t)0,
                         (uint32_t)1024);
    assert_int_equal(rc, SSH_OK);
    rc = sftp_packet_write(sftp, SSH_FXP_READ, buffer);
    SSH_BUFFER_FREE(buffer);
    assert_int_equal(rc, 29);

    rc = sftp_recv_response_msg(sftp, id, true, &msg);
    assert_int_equal(rc, SSH_OK);
    assert_int_equal(msg->packet_type, SSH_FXP_STATUS);
    status = parse_status_msg(msg);
    sftp_message_free(msg);
    assert_int_equal(status->status, SSH_FX_INVALID_HANDLE);
    status_msg_free(status);
}

static void torture_server_sftp_payload_overrun(void **state)
{
    struct test_server_st *tss = *state;
    struct torture_state *s = NULL;
    struct torture_sftp *tsftp = NULL;
    char name[128] = {0};
    sftp_session sftp = NULL;
    sftp_file handle = NULL;
    ssh_buffer buffer = NULL;
    uint32_t id, bad_payload_len = 0x7ffffffc;
    int rc;

#ifdef HAVE_VALGRIND_VALGRIND_H
    if (RUNNING_ON_VALGRIND) {
        /* This malformed message does not crash the server, but keeps waiting
         * for more data as announced in the payloiad length so the opened FD on
         * the server side is leaking when the server terminates.
         * Given that the custom sftp server could store anything into the
         * handles, it should take care of cleaning up the outstanding handles,
         * but this is something to solve in the future. Now just skipping the
         * test.
         */
        skip();
    }
#endif /* HAVE_VALGRIND_VALGRIND_H */

    assert_non_null(tss);

    s = tss->state;
    assert_non_null(s);

    tsftp = s->ssh.tsftp;
    assert_non_null(tsftp);

    sftp = tsftp->sftp;
    assert_non_null(sftp);

    /* Open a file for writing */
    snprintf(name, sizeof(name), "%s/file", tsftp->testdir);
    handle = sftp_open(sftp, name, O_WRONLY | O_CREAT, 0700);
    assert_non_null(handle);

    /* Craft an malicious SFTP packet trying to write to the file with
     * payload_length overrun */
    buffer = ssh_buffer_new();
    assert_non_null(buffer);

    rc = sftp_get_new_id(sftp, &id);
    assert_int_equal(rc, SSH_OK);

    rc = ssh_buffer_pack(buffer,
                         "dbdSqd",
                         bad_payload_len,
                         SSH_FXP_WRITE,
                         id,
                         handle->handle,
                         (uint64_t)0,
                         (uint32_t)0);
    assert_int_equal(rc, SSH_OK);
    rc = ssh_channel_write(sftp->channel,
                           ssh_buffer_get(buffer),
                           ssh_buffer_get_len(buffer));
    assert_int_equal(rc, 29);
    SSH_BUFFER_FREE(buffer);

    /* We do not get answer for this malformed packet -- just kill the
     * connection */
    ssh_string_free(handle->handle);
    free(handle);
}

static void torture_server_sftp_fstat_fsetstat(void **state)
{
    struct test_server_st *tss = *state;
    struct torture_state *s = NULL;
    struct torture_sftp *tsftp = NULL;
    struct sftp_attributes_struct attr = {0};
    sftp_attributes fattr = NULL;
    sftp_session sftp = NULL;
    sftp_file file = NULL;
    char name[128] = {0};
    const char data[] = "0123456789";
    mode_t mode = S_IRUSR | S_IWUSR | S_IRGRP;
    ssize_t len;
    int rc;

    assert_non_null(tss);
    s = tss->state;
    assert_non_null(s);
    tsftp = s->ssh.tsftp;
    assert_non_null(tsftp);
    sftp = tsftp->sftp;
    assert_non_null(sftp);

    snprintf(name, sizeof(name), "%s/server_fsetstat_test", tsftp->testdir);
    file = sftp_open(sftp, name, O_RDWR | O_CREAT, 0700);
    assert_non_null(file);
    len = sftp_write(file, data, strlen(data));
    assert_int_equal(len, strlen(data));

    /* FSTAT */
    fattr = sftp_fstat(file);
    assert_non_null(fattr);
    assert_int_equal(fattr->size, strlen(data));
    assert_int_equal(fattr->permissions, S_IFREG | 0700);
    sftp_attributes_free(fattr);

    /* FSETSTAT changes the open file */
    attr.flags = SSH_FILEXFER_ATTR_SIZE | SSH_FILEXFER_ATTR_PERMISSIONS |
                 SSH_FILEXFER_ATTR_ACMODTIME;
    attr.size = 4;
    attr.permissions = mode;
    attr.atime = 10676;
    attr.mtime = 13467;
    rc = sftp_fsetstat(file, &attr);
    assert_int_equal(rc, SSH_OK);

    fattr = sftp_fstat(file);
    assert_non_null(fattr);
    assert_int_equal(fattr->size, 4);
    assert_int_equal(fattr->permissions, S_IFREG | mode);
    assert_int_equal(fattr->atime, 10676);
    assert_int_equal(fattr->mtime, 13467);
    sftp_attributes_free(fattr);

    /* The file type bits in the permissions field are ignored */
    attr.flags = SSH_FILEXFER_ATTR_PERMISSIONS;
    attr.permissions = S_IFREG | 0600;
    rc = sftp_fsetstat(file, &attr);
    assert_int_equal(rc, SSH_OK);

    fattr = sftp_fstat(file);
    assert_non_null(fattr);
    assert_int_equal(fattr->permissions, S_IFREG | 0600);
    sftp_attributes_free(fattr);

    rc = sftp_close(file);
    assert_int_equal(rc, SSH_OK);
    sftp_unlink(sftp, name);
}

/* FSTAT and FSETSTAT on a directory handle */
static void torture_server_sftp_fstat_fsetstat_dir(void **state)
{
    struct test_server_st *tss = *state;
    struct torture_state *s = NULL;
    struct torture_sftp *tsftp = NULL;
    struct sftp_attributes_struct attr = {0};
    sftp_attributes fattr = NULL;
    sftp_session sftp = NULL;
    sftp_dir dir = NULL;
    int rc;

    assert_non_null(tss);
    s = tss->state;
    assert_non_null(s);
    tsftp = s->ssh.tsftp;
    assert_non_null(tsftp);
    sftp = tsftp->sftp;
    assert_non_null(sftp);

    dir = sftp_opendir(sftp, tsftp->testdir);
    assert_non_null(dir);

    fattr = sftp_dir_fstat(NULL);
    assert_null(fattr);
    rc = sftp_dir_fsetstat(NULL, &attr);
    assert_int_equal(rc, SSH_ERROR);

    rc = sftp_dir_fsetstat(dir, NULL);
    assert_int_equal(rc, SSH_ERROR);
    assert_int_equal(sftp_get_error(sftp), SSH_FX_BAD_MESSAGE);

    fattr = sftp_dir_fstat(dir);
    assert_non_null(fattr);
    assert_int_equal(fattr->type, SSH_FILEXFER_TYPE_DIRECTORY);
    sftp_attributes_free(fattr);

    attr.flags = SSH_FILEXFER_ATTR_ACMODTIME;
    attr.atime = 10676;
    attr.mtime = 13467;
    rc = sftp_dir_fsetstat(dir, &attr);
    assert_int_equal(rc, SSH_OK);

    fattr = sftp_dir_fstat(dir);
    assert_non_null(fattr);
    assert_int_equal(fattr->mtime, 13467);
    sftp_attributes_free(fattr);

    rc = sftp_closedir(dir);
    assert_int_equal(rc, SSH_OK);
}

/* FSTAT and FSETSTAT with a handle the server does not know, and FSETSTAT
 * that the open mode does not allow */
static void torture_server_sftp_fstat_fsetstat_negative(void **state)
{
    struct test_server_st *tss = *state;
    struct torture_state *s = NULL;
    struct torture_sftp *tsftp = NULL;
    struct sftp_attributes_struct attr = {0};
    struct sftp_file_struct bad_file = {0};
    sftp_attributes fattr = NULL;
    sftp_session sftp = NULL;
    sftp_file file = NULL;
    char name[128] = {0};
    int rc;

    assert_non_null(tss);
    s = tss->state;
    assert_non_null(s);
    tsftp = s->ssh.tsftp;
    assert_non_null(tsftp);
    sftp = tsftp->sftp;
    assert_non_null(sftp);

    attr.flags = SSH_FILEXFER_ATTR_SIZE;
    attr.size = 4;

    bad_file.sftp = sftp;
    bad_file.handle = ssh_string_from_char("no such handle");
    assert_non_null(bad_file.handle);

    fattr = sftp_fstat(&bad_file);
    assert_null(fattr);
    assert_int_equal(sftp_get_error(sftp), SSH_FX_INVALID_HANDLE);

    rc = sftp_fsetstat(&bad_file, &attr);
    assert_int_equal(rc, SSH_ERROR);
    assert_int_equal(sftp_get_error(sftp), SSH_FX_INVALID_HANDLE);

    SSH_STRING_FREE(bad_file.handle);

    /* A file opened only for reading cannot be truncated */
    snprintf(name, sizeof(name), "%s/server_fsetstat_ro", tsftp->testdir);
    file = sftp_open(sftp, name, O_WRONLY | O_CREAT, 0600);
    assert_non_null(file);
    rc = sftp_close(file);
    assert_int_equal(rc, SSH_OK);

    file = sftp_open(sftp, name, O_RDONLY, 0);
    assert_non_null(file);
    rc = sftp_fsetstat(file, &attr);
    assert_int_equal(rc, SSH_ERROR);
    rc = sftp_close(file);
    assert_int_equal(rc, SSH_OK);
    sftp_unlink(sftp, name);
}

/* Append one SSH_FXP_REALPATH request for path with the given id */
static void
append_realpath_request(ssh_buffer buffer, uint32_t id, const char *path)
{
    uint32_t path_len = (uint32_t)strlen(path);
    int rc;

    /* length, type, id, path */
    rc = ssh_buffer_pack(buffer,
                         "dbds",
                         (uint32_t)(1 + 4 + 4 + path_len),
                         SSH_FXP_REALPATH,
                         id,
                         path);
    assert_int_equal(rc, SSH_OK);
}

/* Read replies from the channel until the reply to wait_id has arrived,
 * counting the replies to id1 and to id2 on the way */
static void read_replies_until(ssh_channel channel,
                               uint32_t wait_id,
                               uint32_t id1,
                               uint32_t id2,
                               int *count1,
                               int *count2)
{
    uint8_t buf[4096];
    uint32_t have = 0;
    bool done = false;

    *count1 = 0;
    *count2 = 0;

    while (!done) {
        int n = ssh_channel_read_timeout(channel,
                                         buf + have,
                                         sizeof(buf) - have,
                                         0,
                                         5000);
        assert_true(n > 0);
        have += n;

        /* Every complete reply: uint32 length, byte type, uint32 id */
        while (have >= 9) {
            uint32_t plen = PULL_BE_U32(buf, 0);
            uint32_t rid = PULL_BE_U32(buf, 5);

            assert_true(plen + 4 <= sizeof(buf));
            if (have < plen + 4) {
                break;
            }
            if (rid == id1) {
                (*count1)++;
            } else if (rid == id2) {
                (*count2)++;
            }
            if (rid == wait_id) {
                done = true;
            }
            memmove(buf, buf + plen + 4, have - (plen + 4));
            have -= plen + 4;
        }
    }
    assert_int_equal(have, 0);
}

/* A CHANNEL_DATA message may end in the middle of an SFTP request. The
 * requests before it must be answered exactly once, not again once the
 * rest of the incomplete one arrives (#574). */
static void torture_server_sftp_request_split_across_data(void **state)
{
    struct test_server_st *tss = *state;
    struct torture_state *s = NULL;
    struct torture_sftp *tsftp = NULL;
    sftp_session sftp = NULL;
    ssh_buffer buffer = NULL;
    uint32_t id1, id2, split;
    int count1, count2;
    int rc;

    assert_non_null(tss);

    s = tss->state;
    assert_non_null(s);

    tsftp = s->ssh.tsftp;
    assert_non_null(tsftp);

    sftp = tsftp->sftp;
    assert_non_null(sftp);

    buffer = ssh_buffer_new();
    assert_non_null(buffer);

    rc = sftp_get_new_id(sftp, &id1);
    assert_int_equal(rc, SSH_OK);
    append_realpath_request(buffer, id1, ".");
    rc = sftp_get_new_id(sftp, &id2);
    assert_int_equal(rc, SSH_OK);
    append_realpath_request(buffer, id2, ".");

    /* The first request whole and the second one cut in the middle of
     * its path, in one CHANNEL_DATA message ... */
    split = ssh_buffer_get_len(buffer) - 1;
    rc = ssh_channel_write(sftp->channel, ssh_buffer_get(buffer), split);
    assert_int_equal(rc, (int)split);

    /* ... the first one is answered, and the second one is not yet */
    read_replies_until(sftp->channel, id1, id1, id2, &count1, &count2);
    assert_int_equal(count1, 1);
    assert_int_equal(count2, 0);

    /* The rest of the second one in another message */
    rc = ssh_channel_write(sftp->channel,
                           (uint8_t *)ssh_buffer_get(buffer) + split,
                           1);
    assert_int_equal(rc, 1);

    /* Now the second one is answered, and the first one not again. The
     * server answers in order, so a repeated reply to the first one would
     * arrive before the reply to the second one. */
    read_replies_until(sftp->channel, id2, id1, id2, &count1, &count2);
    assert_int_equal(count1, 0);
    assert_int_equal(count2, 1);

    SSH_BUFFER_FREE(buffer);
}

/* Send a request header announcing packet_len bytes and check that the
 * server ends the channel without a reply */
static void assert_request_length_rejected(void **state, uint32_t packet_len)
{
    struct test_server_st *tss = *state;
    struct torture_state *s = NULL;
    struct torture_sftp *tsftp = NULL;
    sftp_session sftp = NULL;
    ssh_buffer buffer = NULL;
    uint8_t buf[64];
    uint32_t id;
    int i, n;
    int rc;

    assert_non_null(tss);

    s = tss->state;
    assert_non_null(s);

    tsftp = s->ssh.tsftp;
    assert_non_null(tsftp);

    sftp = tsftp->sftp;
    assert_non_null(sftp);

    buffer = ssh_buffer_new();
    assert_non_null(buffer);

    rc = sftp_get_new_id(sftp, &id);
    assert_int_equal(rc, SSH_OK);
    rc = ssh_buffer_pack(buffer, "dbd", packet_len, SSH_FXP_REALPATH, id);
    assert_int_equal(rc, SSH_OK);
    rc = ssh_channel_write(sftp->channel,
                           ssh_buffer_get(buffer),
                           ssh_buffer_get_len(buffer));
    assert_int_equal(rc, (int)ssh_buffer_get_len(buffer));
    SSH_BUFFER_FREE(buffer);

    /* No reply, the server ends the channel */
    for (i = 0; i < 10 && !ssh_channel_is_eof(sftp->channel); i++) {
        n = ssh_channel_read_timeout(sftp->channel, buf, sizeof(buf), 0, 500);
        assert_true(n <= 0);
    }
    assert_true(ssh_channel_is_eof(sftp->channel));
}

/* A request longer than the server can process closes the channel instead
 * of leaving the server waiting for the rest */
static void torture_server_sftp_request_too_long(void **state)
{
    assert_request_length_rejected(state, MAX_PACKET_LEN + 1);
}

/* A request without even a type byte closes the channel */
static void torture_server_sftp_request_zero_length(void **state)
{
    assert_request_length_rejected(state, 0);
}

static void torture_server_sftp_after_channel_close(void **state)
{
    struct test_server_st *tss = *state;
    struct torture_state *s = NULL;
    struct torture_sftp *tsftp = NULL;
    char tmp_file[PATH_MAX] = {0};
    sftp_session sftp = NULL;
    sftp_file handle = NULL;
    struct stat sb;
    int rc;

    assert_non_null(tss);

    s = tss->state;
    assert_non_null(s);

    tsftp = s->ssh.tsftp;
    assert_non_null(tsftp);

    sftp = tsftp->sftp;
    assert_non_null(sftp);

    snprintf(tmp_file, sizeof(tmp_file), "%s/newfile", tss->temp_dir);

    /* Close the channel */
    ssh_channel_close(sftp->channel);
    /* Reset the flags so the channel looks open for the caller so we do not
     * have to reimplement sending the message in the test */
    sftp->channel->local_eof = 0;
    sftp->channel->state = SSH_CHANNEL_STATE_OPEN;
    sftp->channel->flags &= ~SSH_CHANNEL_FLAG_CLOSED_LOCAL;

    /* Create a new file */
    handle = sftp_open(sftp, tmp_file, O_WRONLY | O_CREAT, 0751);
    assert_null(handle);

    /* Should not be created */
    rc = stat(tmp_file, &sb);
    assert_int_equal(rc, -1);
}

static void torture_sftp_users_groups_by_id_basic(void **state)
{
    struct test_server_st *tss = *state;
    struct torture_state *s = NULL;
    struct torture_sftp *tsftp = NULL;
    sftp_name_id_map users_map = NULL;
    sftp_name_id_map groups_map = NULL;
    int rc;

    assert_non_null(tss);

    s = tss->state;
    assert_non_null(s);

    tsftp = s->ssh.tsftp;
    assert_non_null(tsftp);

    rc = sftp_extension_supported(tsftp->sftp,
                                  "users-groups-by-id@openssh.com",
                                  "1");
    assert_int_equal(rc, 1);

    users_map = sftp_name_id_map_new(2);
    assert_non_null(users_map);

    groups_map = sftp_name_id_map_new(2);
    assert_non_null(groups_map);

    users_map->ids[0] = TORTURE_SSH_USER_ID_BOB;
    users_map->ids[1] = TORTURE_SSH_USER_ID_ALICE;

    groups_map->ids[0] = TORTURE_SSH_GROUP_ID_ROOT;
    groups_map->ids[1] = TORTURE_SSH_GROUP_ID_COMMON;

    rc = sftp_get_users_groups_by_id(tsftp->sftp, users_map, groups_map);
    assert_int_equal(rc, 0);

    assert_non_null(users_map->names[0]);
    assert_string_equal(users_map->names[0], TORTURE_SSH_USER_BOB);

    assert_non_null(users_map->names[1]);
    assert_string_equal(users_map->names[1], TORTURE_SSH_USER_ALICE);

    assert_non_null(groups_map->names[0]);
    assert_string_equal(groups_map->names[0], TORTURE_SSH_GROUP_ROOT);

    assert_non_null(groups_map->names[1]);
    assert_string_equal(groups_map->names[1], TORTURE_SSH_GROUP_COMMON);

    sftp_name_id_map_free(users_map);
    sftp_name_id_map_free(groups_map);
}

static void torture_sftp_users_groups_by_id_unknown(void **state)
{
    struct test_server_st *tss = *state;
    struct torture_state *s = NULL;
    struct torture_sftp *tsftp = NULL;
    sftp_name_id_map users_map = NULL;
    sftp_name_id_map groups_map = NULL;
    int rc;

    assert_non_null(tss);

    s = tss->state;
    assert_non_null(s);

    tsftp = s->ssh.tsftp;
    assert_non_null(tsftp);

    rc = sftp_extension_supported(tsftp->sftp,
                                  "users-groups-by-id@openssh.com",
                                  "1");
    assert_int_equal(rc, 1);

    users_map = sftp_name_id_map_new(1);
    assert_non_null(users_map);

    groups_map = sftp_name_id_map_new(1);
    assert_non_null(groups_map);

    /* Set User ID and Group ID that do not exist */
    users_map->ids[0] = TEST_INVALID_ID_1;
    groups_map->ids[0] = TEST_INVALID_ID_1;

    rc = sftp_get_users_groups_by_id(tsftp->sftp, users_map, groups_map);
    assert_int_equal(rc, 0);

    assert_non_null(users_map->names[0]);
    assert_string_equal(users_map->names[0], "");

    assert_non_null(groups_map->names[0]);
    assert_string_equal(groups_map->names[0], "");

    sftp_name_id_map_free(users_map);
    sftp_name_id_map_free(groups_map);
}

static void torture_sftp_users_groups_by_id_users_only(void **state)
{
    struct test_server_st *tss = *state;
    struct torture_state *s = NULL;
    struct torture_sftp *tsftp = NULL;
    sftp_name_id_map users_map = NULL;
    int rc;

    assert_non_null(tss);

    s = tss->state;
    assert_non_null(s);

    tsftp = s->ssh.tsftp;
    assert_non_null(tsftp);

    rc = sftp_extension_supported(tsftp->sftp,
                                  "users-groups-by-id@openssh.com",
                                  "1");
    assert_int_equal(rc, 1);

    users_map = sftp_name_id_map_new(1);
    assert_non_null(users_map);

    users_map->ids[0] = TORTURE_SSH_USER_ID_ALICE;

    rc = sftp_get_users_groups_by_id(tsftp->sftp, users_map, NULL);
    assert_int_equal(rc, 0);
    assert_non_null(users_map->names[0]);
    assert_string_equal(users_map->names[0], TORTURE_SSH_USER_ALICE);

    sftp_name_id_map_free(users_map);
}

static void torture_sftp_users_groups_by_id_groups_only(void **state)
{
    struct test_server_st *tss = *state;
    struct torture_state *s = NULL;
    struct torture_sftp *tsftp = NULL;
    sftp_name_id_map groups_map = NULL;
    int rc;

    assert_non_null(tss);

    s = tss->state;
    assert_non_null(s);

    tsftp = s->ssh.tsftp;
    assert_non_null(tsftp);

    rc = sftp_extension_supported(tsftp->sftp,
                                  "users-groups-by-id@openssh.com",
                                  "1");
    assert_int_equal(rc, 1);

    groups_map = sftp_name_id_map_new(1);
    assert_non_null(groups_map);

    groups_map->ids[0] = TORTURE_SSH_GROUP_ID_ROOT;

    rc = sftp_get_users_groups_by_id(tsftp->sftp, NULL, groups_map);
    assert_int_equal(rc, 0);
    assert_non_null(groups_map->names[0]);
    assert_string_equal(groups_map->names[0], TORTURE_SSH_GROUP_ROOT);

    sftp_name_id_map_free(groups_map);
}

static void torture_sftp_users_groups_by_id_multiple(void **state)
{
    struct test_server_st *tss = *state;
    struct torture_state *s = NULL;
    struct torture_sftp *tsftp = NULL;
    sftp_name_id_map users_map = NULL;
    sftp_name_id_map groups_map = NULL;
    uint32_t i = 0;
    int rc;

    struct {
        uid_t id;
        const char *name;
    } expected_users[] = {
        {TORTURE_SSH_USER_ID_BOB, TORTURE_SSH_USER_BOB},
        {TEST_INVALID_ID_1, ""},
        {TORTURE_SSH_USER_ID_ALICE, TORTURE_SSH_USER_ALICE},
        {TEST_INVALID_ID_2, ""},
        {TORTURE_SSH_USER_ID_CHARLIE, TORTURE_SSH_USER_CHARLIE}};
    size_t num_expected_users = ARRAY_SIZE(expected_users);

    struct {
        gid_t id;
        const char *name;
    } expected_groups[] = {
        {TORTURE_SSH_GROUP_ID_ROOT, TORTURE_SSH_GROUP_ROOT},
        {TEST_INVALID_ID_1, ""},
        {TORTURE_SSH_GROUP_ID_COMMON, TORTURE_SSH_GROUP_COMMON},
        {TEST_INVALID_ID_2, ""},
        {TORTURE_SSH_GROUP_ID_SSHD, TORTURE_SSH_GROUP_SSHD}};
    size_t num_expected_groups = ARRAY_SIZE(expected_groups);

    assert_non_null(tss);
    s = tss->state;
    assert_non_null(s);

    tsftp = s->ssh.tsftp;
    assert_non_null(tsftp);

    rc = sftp_extension_supported(tsftp->sftp,
                                  "users-groups-by-id@openssh.com",
                                  "1");
    assert_int_equal(rc, 1);

    users_map = sftp_name_id_map_new(num_expected_users);
    assert_non_null(users_map);

    groups_map = sftp_name_id_map_new(num_expected_groups);
    assert_non_null(groups_map);

    for (i = 0; i < num_expected_users; i++) {
        users_map->ids[i] = expected_users[i].id;
    }

    for (i = 0; i < num_expected_groups; i++) {
        groups_map->ids[i] = expected_groups[i].id;
    }

    rc = sftp_get_users_groups_by_id(tsftp->sftp, users_map, groups_map);
    assert_int_equal(rc, 0);

    for (i = 0; i < num_expected_users; i++) {
        assert_non_null(users_map->names[i]);
        assert_string_equal(users_map->names[i], expected_users[i].name);
    }

    for (i = 0; i < num_expected_groups; i++) {
        assert_non_null(groups_map->names[i]);
        assert_string_equal(groups_map->names[i], expected_groups[i].name);
    }

    sftp_name_id_map_free(users_map);
    sftp_name_id_map_free(groups_map);
}

static void torture_sftp_users_groups_by_id_negative(void **state)
{
    struct test_server_st *tss = *state;
    struct torture_state *s = NULL;
    struct torture_sftp *tsftp = NULL;
    int rc;

    assert_non_null(tss);

    s = tss->state;
    assert_non_null(s);

    tsftp = s->ssh.tsftp;
    assert_non_null(tsftp);

    rc = sftp_extension_supported(tsftp->sftp,
                                  "users-groups-by-id@openssh.com",
                                  "1");
    assert_int_equal(rc, 1);

    rc = sftp_get_users_groups_by_id(NULL, NULL, NULL);
    assert_int_equal(rc, SSH_ERROR);

    rc = sftp_get_users_groups_by_id(tsftp->sftp, NULL, NULL);
    assert_int_equal(rc, SSH_ERROR);
}

int torture_run_tests(void) {
    int rc;
    struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(torture_server_establish_sftp,
                                        session_setup,
                                        session_teardown),
        cmocka_unit_test_setup_teardown(torture_server_test_sftp_function,
                                        session_setup,
                                        session_teardown),
        cmocka_unit_test_setup_teardown(torture_server_sftp_init_repeat,
                                        session_setup,
                                        session_teardown),
        cmocka_unit_test_setup_teardown(torture_server_sftp_open_read_write,
                                        session_setup_sftp,
                                        session_teardown),
        cmocka_unit_test_setup_teardown(torture_server_sftp_mkdir,
                                        session_setup_sftp,
                                        session_teardown),
        cmocka_unit_test_setup_teardown(torture_server_sftp_realpath,
                                        session_setup_sftp,
                                        session_teardown),
        cmocka_unit_test_setup_teardown(torture_server_sftp_symlink,
                                        session_setup_sftp,
                                        session_teardown),
        cmocka_unit_test_setup_teardown(torture_server_sftp_extended,
                                        session_setup_sftp,
                                        session_teardown),
        cmocka_unit_test_setup_teardown(torture_server_sftp_setstat,
                                        session_setup_sftp,
                                        session_teardown),
        cmocka_unit_test_setup_teardown(torture_server_sftp_readdir,
                                        session_setup_sftp,
                                        session_teardown),
        cmocka_unit_test_setup_teardown(
            torture_server_sftp_readdir_lstat_failure,
            session_setup_sftp,
            session_teardown),
        cmocka_unit_test_setup_teardown(torture_server_sftp_handles_exhaustion,
                                        session_setup_sftp,
                                        session_teardown),
        cmocka_unit_test_setup_teardown(
            torture_server_sftp_opendir_handles_exhaustion,
            session_setup_sftp,
            session_teardown),
        cmocka_unit_test_setup_teardown(torture_server_sftp_handle_overrun,
                                        session_setup_sftp,
                                        session_teardown),
        cmocka_unit_test_setup_teardown(torture_server_sftp_payload_overrun,
                                        session_setup_sftp,
                                        session_teardown),
        cmocka_unit_test_setup_teardown(torture_server_sftp_after_channel_close,
                                        session_setup_sftp,
                                        session_teardown),
        cmocka_unit_test_setup_teardown(torture_server_sftp_fstat_fsetstat,
                                        session_setup_sftp,
                                        session_teardown),
        cmocka_unit_test_setup_teardown(torture_server_sftp_fstat_fsetstat_dir,
                                        session_setup_sftp,
                                        session_teardown),
        cmocka_unit_test_setup_teardown(
            torture_server_sftp_fstat_fsetstat_negative,
            session_setup_sftp,
            session_teardown),
        cmocka_unit_test_setup_teardown(
            torture_server_sftp_request_split_across_data,
            session_setup_sftp,
            session_teardown),
        cmocka_unit_test_setup_teardown(torture_server_sftp_request_too_long,
                                        session_setup_sftp,
                                        session_teardown),
        cmocka_unit_test_setup_teardown(torture_server_sftp_request_zero_length,
                                        session_setup_sftp,
                                        session_teardown),
        cmocka_unit_test_setup_teardown(torture_sftp_users_groups_by_id_basic,
                                        session_setup_sftp,
                                        session_teardown),
        cmocka_unit_test_setup_teardown(torture_sftp_users_groups_by_id_unknown,
                                        session_setup_sftp,
                                        session_teardown),
        cmocka_unit_test_setup_teardown(
            torture_sftp_users_groups_by_id_users_only,
            session_setup_sftp,
            session_teardown),
        cmocka_unit_test_setup_teardown(
            torture_sftp_users_groups_by_id_groups_only,
            session_setup_sftp,
            session_teardown),
        cmocka_unit_test_setup_teardown(
            torture_sftp_users_groups_by_id_multiple,
            session_setup_sftp,
            session_teardown),
        cmocka_unit_test_setup_teardown(
            torture_sftp_users_groups_by_id_negative,
            session_setup_sftp,
            session_teardown),
    };

    setenv("TZ", "UTC", 1);

    ssh_init();

    torture_filter_tests(tests);
    rc = cmocka_run_group_tests(tests,
            setup_default_server,
            teardown_default_server);

    ssh_finalize();

    return rc;
}
