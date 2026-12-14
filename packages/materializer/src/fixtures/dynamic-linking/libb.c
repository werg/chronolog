#include <stdio.h>
typedef int (*fn)(int);
extern int a_twice(int);
extern int a_count;
extern const char* a_name(void);
extern int main_value(void);
extern int apply(fn, int);
extern int main_getc(void);
static int plus_one(int x) { return x + 1; }
fn b_ptr = a_twice;
// The main's function: its address here must equal its address in the main.
int (*b_value)(void) = main_value;
int b_entry(int x) {
  int c = main_getc(); // waits for input with this frame on the stack
  int r = apply(plus_one, x) + b_ptr(x) + main_value();
  printf("b: %s got %c a_count=%d\n", a_name(), c, a_count);
  return r;
}
