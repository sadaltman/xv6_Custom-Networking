#include "types.h"
#include "param.h"
#include "spinlock.h"
#include "riscv.h"
#include "memlayout.h"
#include "proc.h"
#include "defs.h"
#include "memstat.h"

static struct pageinfo *
find_pi(struct proc *p, uint64 va)
{
  for(int i = 0; i < p->npages_tracked; i++){
    if(p->pages[i].va == va)
      return &p->pages[i];
  }
  return 0;
}

int
kmemstat(struct proc_mem_stat *info)
{
  struct proc *p = myproc();
  if(info == 0)
    return -1;

  info->pid = p->pid;
  info->next_fifo_seq = p->next_fifo_seq;

  // total virtual pages from 0..p->sz (rounded up)
  int total = (p->sz == 0) ? 0 : (PGROUNDUP(p->sz) / PGSIZE);
  info->num_pages_total = total;

  int resident = 0, swapped = 0;

  // Report lowest-address pages up to MAX_PAGES_INFO.
  int reported = 0;
  for(uint64 va = 0; va < PGROUNDUP(p->sz) && reported < MAX_PAGES_INFO; va += PGSIZE){
    struct pageinfo *pi = find_pi(p, va);
    int state = UNMAPPED;
    int is_dirty = 0;
    int seq = -1;
    int slot = -1;

    if(pi){
      state = pi->state;
      is_dirty = pi->dirty;
      seq = pi->seq;
      slot = pi->swap_slot;
    } else {
      // Not tracked; check if it's currently mapped (e.g., stack page).
      pte_t *pte = walk(p->pagetable, va, 0);
      if(pte && (*pte & PTE_V) && (*pte & PTE_U)){
        state = RESIDENT;
        // seq is unknown for untracked resident pages; leave -1.
      }
    }

    info->pages[reported].va = va;
    info->pages[reported].state = state;
    info->pages[reported].is_dirty = is_dirty;
    info->pages[reported].seq = seq;
    info->pages[reported].swap_slot = slot;

    if(state == RESIDENT) resident++;
    else if(state == SWAPPED) swapped++;
    reported++;
  }

  info->num_resident_pages = resident;
  info->num_swapped_pages = swapped;
  return 0;
}
