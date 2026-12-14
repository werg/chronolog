#include <stdlib.h>
#include <string.h>
extern int main_counter;
int a_count = 7;
static char* buf; // zero-initialized (bss)
int a_twice(int x) { a_count++; return 2 * x; }
const char* a_name(void) {
  if (!buf) { buf = malloc(16); strcpy(buf, "liba"); }
  return buf;
}
__attribute__((constructor)) static void init(void) { a_count += 1000; main_counter += 1; }
