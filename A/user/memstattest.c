#include "kernel/types.h"
#include "kernel/stat.h"
#include "user/user.h"
#include "kernel/memstat.h"

int
main(void)
{
  struct proc_mem_stat st;
  if(memstat(&st) < 0){
    printf("memstat failed\n");
    exit(1);
  }
  printf("pid=%d total=%d resident=%d swapped=%d next_seq=%d\n",
         st.pid, st.num_pages_total, st.num_resident_pages, 
         st.num_swapped_pages, st.next_fifo_seq);
  for(int i=0; i<st.num_pages_total && i<MAX_PAGES_INFO; i++){
    struct page_stat *ps = &st.pages[i];
    const char *s = ps->state==RESIDENT?"RES":(ps->state==SWAPPED?"SWP":"UNM");
    printf("va=%p state=%s seq=%d dirty=%d slot=%d\n", 
      (void*)ps->va, s, ps->seq, ps->is_dirty, ps->swap_slot);
  }
  exit(0);
}
