#include "kernel/types.h"
#include "kernel/stat.h"
#include "user/user.h"
#include "kernel/vm.h"

// Simple test: allocate 10 pages lazily, touch first byte of each
// Expect physical allocation to happen only on touch, not on sbrk.
int main() {
  int pages = 10;
  char *base = sbrklazy(pages * 4096);
  if(base == (char*)-1) {
    printf("sbrklazy failed\n");
    return 1;
  }
  printf("Allocated (lazy) %d pages starting at %p\n", pages, base);
  for(int i=0;i<pages;i++) {
    char *p = base + i*4096;
    // read before write (should be zero)
    if(*p != 0) {
      printf("page %d not zero-initialized (%d)\n", i, *p);
      return 1;
    }
    *p = (char)(i+1);
  }
  // verify writes
  for(int i=0;i<pages;i++) {
    char *p = base + i*4096;
    if(*p != (char)(i+1)) {
      printf("mismatch at page %d got %d expected %d\n", i, *p, i+1);
      return 1;
    }
  }
  printf("lazy test passed\n");
  return 0;
}
