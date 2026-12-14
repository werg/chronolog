// A C++ program that throws and catches across the points where it waits for input
// (docs/WASI_PROCESSES.md, "Exceptions"). Built by build.sh.
#include <string.h>
#include <unistd.h>

struct Err { int code; };

static void say(const char* s) { (void)write(1, s, strlen(s)); }
static void sayByte(const char* label, char c) { char s[2] = { c, 0 }; say(label); say(s); say("\n"); }

// One byte of input. A resident process stops here until it has one; at the end of input it
// reads '.'.
static char next() {
  char c = 0;
  for (;;) {
    ssize_t n = read(0, &c, 1);
    if (n == 1) return c;
    if (n == 0) return '.';
  }
}

// Its destructor waits for input while the exception unwinds through it.
struct Guard { ~Guard() { sayByte("cleanup:", next()); } };

static int deep(int x) {
  Guard g;
  if (x > 2) throw Err{x};
  return x;
}

int main() {
  say("start\n");
  try {
    next();
    deep(5);
    say("unreachable\n");
  } catch (const Err& e) {
    // Waits inside the handler, with the exception still alive.
    char c = next();
    sayByte("caught:", c);
    if (c == '!') throw;  // escapes main: the process traps
    if (e.code != 5) say("bad code\n");
  }
  try { throw 7; } catch (int v) { say(v == 7 ? "int ok\n" : "int bad\n"); }
  return 0;
}
