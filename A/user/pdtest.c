#include "kernel/types.h"
#include "user/user.h"

#define PGSIZE 4096

int
main(int argc, char *argv[])
{
  int target = 4096;
  if (argc > 1) {
    int t = atoi(argv[1]);
    if (t > 0) target = t;
  }

  printf("--- Starting Page Replacement (FIFO) Test ---\n");
  printf("Attempting to allocate and touch %d pages to force eviction.\n", target);
  printf("This may kill the process when swap is full; watch kernel logs for MEMFULL/VICTIM/EVICT.\n");

  // Allocate pointer array and CHECK for failure (prevents panic: walk)
  char **pages = (char**) sbrk(sizeof(char*) * target);
  if (pages == (void*)-1) {
    printf("Failed to allocate pages array for %d entries\n", target);
    exit(1);
  }

  int i;
  for (i = 0; i < target; i++) {
    // Use lazy growth so touching triggers faults/evictions
    char *p = sbrklazy(PGSIZE);
    if (p == (char*)-1) {
      printf("sbrk(lazy) failed at page %d\n", i);
      break;
    }
    pages[i] = p;

    // Touch to fault-in and mark dirty
    pages[i][0] = (char)('a' + (i % 26));

    if ((i+1) % 100 == 0)
      printf("...allocated and touched %d pages\n", i+1);
  }

  int num = i;
  printf("Finished allocation: %d pages.\n", num);
  printf("Note: Content checks do not prove FIFO; see kernel logs for eviction order.\n");

  int check = num < 100 ? num : 100;
  int ok = 0, bad = 0;
  for (i = num - 1; i >= num - check; i--) {
    if (pages[i][0] == (char)('a' + (i % 26))) ok++; else bad++;
  }
  if (bad)
    printf("Error: %d mismatches in recent pages\n", bad);
  else
    printf("Success: All %d recent pages matched (note: this does NOT verify FIFO)\n", ok);

  exit(0);
}