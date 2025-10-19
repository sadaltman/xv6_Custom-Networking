#include "kernel/types.h"
#include "kernel/stat.h"
#include "kernel/riscv.h"
#include "user/user.h"

// swaptest: allocate and dirty pages to trigger SWAPOUT, then revisit to trigger SWAPIN
int
main(int argc, char **argv)
{
  // Default below max swap slots to avoid forced kill so we see the final print
  int pages = 2048;
  int step = 1;
  if(argc > 1){
    int p = atoi(argv[1]);
    if(p > 0) pages = p;
  }
  char *base = sbrklazy(pages * PGSIZE);
  if(base == (char*)-1){
    printf("swaptest: sbrklazy failed\n");
    exit(1);
  }
  // Touch every page to make it resident and dirty
  for(int i=0;i<pages;i+=step){
    base[i*PGSIZE] = (char)(i & 0xff);
  }
  // Now re-scan to force swap-ins; verify content
  int errs = 0;
  for(int i=0;i<pages;i+=step){
    if(base[i*PGSIZE] != (char)(i & 0xff)){
      errs++;
    }
  }
  printf("swaptest done, errs=%d\n", errs);
  exit(0);
}