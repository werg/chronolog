// Atomic operations of several widths in a library, whose code other threads take turns in.
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>

static atomic_int calls;
static _Atomic long long wide;
static _Atomic unsigned char small = 250;

long counted(void) {
  for (int i = 0; i < 10; i++) small++;
  return calls * 1000 + (int)(wide / 1000000000000) + small;
}

void *work(void *lock) {
  for (int i = 0; i < 20; i++) {
    pthread_mutex_lock(lock);
    int before = calls;
    sched_yield(); // the others want the lock meanwhile
    calls = before + 1;
    pthread_mutex_unlock(lock);
    atomic_fetch_add(&wide, 1000000000000);
  }
  return 0;
}
