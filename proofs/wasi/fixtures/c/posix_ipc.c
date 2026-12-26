/* SPDX-License-Identifier: MIT
 * Real C / libchronolog-posix multi-process ZK proof fixture exercising:
 *   - socketpair(AF_UNIX, SOCK_STREAM, 0, sv)
 *   - mmap(..., PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0)
 *   - sigaction(SIGUSR1, ...) + kill(ppid, SIGUSR1)
 *   - fork() + waitpid()
 *   - sendmsg() / recvmsg() with SCM_RIGHTS descriptor passing
 */
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

static volatile sig_atomic_t got_sig = 0;

static void on_sigusr1(int sig) {
  got_sig = sig;
}

static void fail(int code) {
  _exit(code);
}

int main(void) {
  int sv[2];
  if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) fail(1);

  int32_t *shm = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
  if (shm == MAP_FAILED) fail(2);
  shm[0] = 42;

  struct sigaction sa;
  memset(&sa, 0, sizeof sa);
  sa.sa_handler = on_sigusr1;
  sigemptyset(&sa.sa_mask);
  if (sigaction(SIGUSR1, &sa, NULL) != 0) fail(3);

  pid_t pid = fork();
  if (pid < 0) fail(4);

  if (pid == 0) {
    /* Child: receive a pipe read-end via SCM_RIGHTS over sv[1], read its payload,
     * update MAP_SHARED memory, signal parent with SIGUSR1, and reply on sv[1]. */
    close(sv[0]);

    char tag[4] = {0};
    struct iovec iov = {.iov_base = tag, .iov_len = sizeof tag};
    union {
      char buf[CMSG_SPACE(sizeof(int))];
      struct cmsghdr align;
    } cbuf;
    memset(&cbuf, 0, sizeof cbuf);

    struct msghdr msg;
    memset(&msg, 0, sizeof msg);
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf.buf;
    msg.msg_controllen = sizeof cbuf.buf;

    ssize_t n = recvmsg(sv[1], &msg, 0);
    if (n <= 0) fail(20);

    struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
    if (!cm || cm->cmsg_level != SOL_SOCKET || cm->cmsg_type != SCM_RIGHTS) fail(21);
    int rfd = -1;
    memcpy(&rfd, CMSG_DATA(cm), sizeof rfd);
    if (rfd < 0) fail(22);

    char secret[32] = {0};
    ssize_t rn = read(rfd, secret, sizeof secret - 1);
    if (rn <= 0) fail(23);
    close(rfd);

    shm[0] += 1337;

    if (kill(getppid(), SIGUSR1) != 0) fail(24);

    char reply[48];
    int rlen = snprintf(reply, sizeof reply, "ACK:%s", secret);
    if (rlen <= 0 || write(sv[1], reply, (size_t)rlen) != rlen) fail(25);

    close(sv[1]);
    _exit(0);
  }

  /* Parent: create a pipe AFTER fork, send its read-end via SCM_RIGHTS, read reply, reap child. */
  close(sv[1]);

  int pfd[2];
  if (pipe(pfd) != 0) fail(5);
  const char *payload = "C_POSIX_IPC";
  if (write(pfd[1], payload, strlen(payload)) != (ssize_t)strlen(payload)) fail(6);
  close(pfd[1]);

  char tag[1] = {'F'};
  struct iovec iov = {.iov_base = tag, .iov_len = 1};
  union {
    char buf[CMSG_SPACE(sizeof(int))];
    struct cmsghdr align;
  } cbuf;
  memset(&cbuf, 0, sizeof cbuf);

  struct msghdr msg;
  memset(&msg, 0, sizeof msg);
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;
  msg.msg_control = cbuf.buf;
  msg.msg_controllen = CMSG_SPACE(sizeof(int));

  struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
  cm->cmsg_level = SOL_SOCKET;
  cm->cmsg_type = SCM_RIGHTS;
  cm->cmsg_len = CMSG_LEN(sizeof(int));
  memcpy(CMSG_DATA(cm), &pfd[0], sizeof(int));

  if (sendmsg(sv[0], &msg, 0) != 1) fail(7);
  close(pfd[0]);

  char reply[64] = {0};
  ssize_t rn;
  do {
    rn = read(sv[0], reply, sizeof reply - 1);
  } while (rn < 0 && errno == EINTR);
  if (rn <= 0) fail(8);
  close(sv[0]);

  int status = 0;
  pid_t wp;
  do {
    wp = waitpid(pid, &status, 0);
  } while (wp < 0 && errno == EINTR);
  if (wp != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 0) fail(9);

  int32_t final_shm = shm[0];
  if (munmap(shm, 4096) != 0) fail(10);

  if (got_sig != SIGUSR1) fail(11);
  if (final_shm != 1379) fail(12);

  printf("C_POSIX_OK sig=%d shm=%d msg=%s\n", (int)got_sig, (int)final_shm, reply);
  return 0;
}
