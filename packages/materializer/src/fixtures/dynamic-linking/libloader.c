#include <dlfcn.h>
#include <stdio.h>
extern int main_getc(void);
// A library that loads another one itself: its dl calls share the process's loader with the main,
// so its handles and its dlerror slot are the main's.
void* loader_handle;
int loader_entry(int x) {
  loader_handle = dlopen("liba.so", RTLD_NOW);
  if (!loader_handle) { printf("loader: %s\n", dlerror()); return -1; }
  int (*twice)(int) = (int (*)(int))dlsym(loader_handle, "a_twice");
  int c = main_getc(); // waits with this frame on the stack and liba loaded from here
  dlsym(loader_handle, "nope"); // leaves its error for whoever calls dlerror next
  printf("loader: got %c twice=%d\n", c, twice(x));
  return twice(x) + 1;
}
