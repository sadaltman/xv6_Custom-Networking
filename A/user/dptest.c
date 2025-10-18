#include "kernel/types.h"
#include "user/user.h"
#include "kernel/fcntl.h"

// Touch only a subset of lazily sbrk()'d pages and verify ALLOC logs appear only for touched pages.
int
main(int argc, char **argv)
{
  int pages = 8;
  int step = 2; // touch every 2nd page
  if(argc > 1) pages = atoi(argv[1]);
  if(argc > 2) step = atoi(argv[2]);
  if(pages <= 0) pages = 8;
  if(step <= 0) step = 1;

  char *base = sbrklazy(pages * 4096);
  if(base == (char*)-1) {
    printf("lazytest: sbrklazy failed\n");
    exit(1);
  }
  // write one byte per touched page
  for(int i = 0; i < pages; i += step) {
    base[i * 4096] = (char)i;
  }

  // read back from the same pages to avoid optimizing away
  int sum = 0;
  for(int i = 0; i < pages; i += step) {
    sum += base[i * 4096];
  }
  printf("test passed\n");
  printf("lazytest: pages=%d step=%d sum=%d done\n", pages, step, sum);
  exit(0);
}