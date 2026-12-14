// A dynamic main: each input byte is a command that loads or calls a side module.
#include <cstdio>
#include <dlfcn.h>
#include <unistd.h>

extern "C" {
int main_counter = 100;
int main_value(void) { return 42; }
typedef int (*fn)(int);
int apply(fn f, int x) { return f(x); }
// One byte of input, '.' at its end. A resident process stops here until it has one. A side
// module calls this too, so the process waits with the side module's frame on the stack.
int main_getc(void) {
  char c = 0;
  for (;;) {
    ssize_t n = read(0, &c, 1);
    if (n == 1) return c;
    if (n == 0) return '.';
  }
}
int main_throw(int x) { if (x < 0) throw x; return x * 10; }
}

static void* load(const char* path) {
  void* handle = dlopen(path, RTLD_NOW);
  if (handle == nullptr) printf("dlopen %s: %s\n", path, dlerror());
  return handle;
}

int main() {
  printf("start\n");
  for (int c = main_getc(); c != '.' && c != 'q'; c = main_getc()) {
    if (c == 'a') {
      void* a = load("liba.so");
      if (a == nullptr) continue;
      auto name = (const char* (*)())dlsym(a, "a_name");
      int* count = (int*)dlsym(a, "a_count");
      printf("a: %s count=%d main_counter=%d\n", name(), *count, main_counter);
    } else if (c == 'b') {
      void* b = load("libb.so");
      if (b == nullptr) continue;
      fn entry = (fn)dlsym(b, "b_entry");
      int r = entry(3);
      auto value = (int (**)(void))dlsym(b, "b_value");
      printf("b_entry=%d same=%d\n", r, *value == main_value);
    } else if (c == 't') {
      void* t = load("libthrow.so");
      if (t == nullptr) continue;
      fn thrower = (fn)dlsym(t, "thrower");
      fn catcher = (fn)dlsym(t, "catcher");
      try { thrower(5); } catch (int e) { printf("main caught %d\n", e); }
      printf("catcher=%d\n", catcher(-7));
    } else if (c == 's') {
      void* a = load("liba.so");
      if (a == nullptr) continue;
      void* missing = dlsym(a, "nope");
      printf("nope=%d: %s\n", missing == nullptr, dlerror());
      printf("again=%d close=%d\n", dlerror() == nullptr, dlclose(a));
    } else if (c == 'l') {
      void* l = load("libloader.so");
      if (l == nullptr) continue;
      int r = ((fn)dlsym(l, "loader_entry"))(5);
      // One loader: the library's handle is the main's, and its error waits in the one slot.
      void** handle = (void**)dlsym(l, "loader_handle");
      void* a = dlopen("liba.so", RTLD_NOW);
      printf("loader_entry=%d same=%d main dlerror: %s\n", r, a == *handle, dlerror());
    } else if (c == 'm') {
      load("missing.so");
    } else if (c == 'u') {
      load("libunresolved.so");
    }
  }
  return 0;
}
