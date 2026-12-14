extern "C" int main_throw(int);
// Thrown here, caught by the main.
extern "C" int thrower(int x) { throw x * 2; }
// Thrown by the main, caught here.
extern "C" int catcher(int x) {
  try { return main_throw(x); } catch (int e) { return e - 1; }
}
