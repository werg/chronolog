// A program with threads that run in a library it loads (wasi-proc-v3-threads.test.ts).
#include <dlfcn.h>
#include <pthread.h>
#include <stdio.h>

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;

int main(void) {
  pthread_t t[3];
  printf("%d ", dlopen("libwaits.so", RTLD_NOW) != 0);
  puts(dlerror());
  void *lib = dlopen("libthreads.so", RTLD_NOW);
  if (!lib) { puts(dlerror()); return 1; }
  void *(*work)(void *) = (void *(*)(void *))dlsym(lib, "work");
  long (*counted)(void) = (long (*)(void))dlsym(lib, "counted");
  for (int i = 0; i < 3; i++) if (pthread_create(&t[i], 0, work, &lock)) return 2;
  for (int i = 0; i < 3; i++) pthread_join(t[i], 0);
  printf("%ld\n", counted());
  return 0;
}
