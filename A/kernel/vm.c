#include "param.h"
#include "types.h"
#include "memlayout.h"
#include "elf.h"
#include "riscv.h"
#include "defs.h"
#include "spinlock.h"
#include "proc.h"
#include "fs.h"
#include "sleeplock.h"
#include "file.h"
#include "stat.h"

// Demand paging logging control.
#ifndef DP_LOG
#define DP_LOG 1  // set to 1 to enable verbose demand paging logging
#endif
#define DP_PRINT(...) do { if(DP_LOG) printf(__VA_ARGS__); } while(0)

/*
 * the kernel's page table.
 */
pagetable_t kernel_pagetable;

extern char etext[];  // kernel.ld sets this to end of kernel code.

extern char trampoline[]; // trampoline.S

extern int flags2perm(int);
// Access proc table from here.
extern struct proc proc[NPROC];
// Forward declarations for helpers used before their definitions.
struct pageinfo;
static struct pageinfo *lookup_pageinfo(struct proc *p, uint64 va);
static void free_swap_slot(struct proc *p, int slot);
static int free_empty_pagetables_r(pagetable_t pagetable);
// Exported helper for proc exit cleanup.
void clear_all_pageinfo(struct proc *p);
// Make a direct-map page table for the kernel.
pagetable_t
kvmmake(void)
{
  pagetable_t kpgtbl;

  kpgtbl = (pagetable_t) kalloc();
  memset(kpgtbl, 0, PGSIZE);

  // uart registers
  kvmmap(kpgtbl, UART0, UART0, PGSIZE, PTE_R | PTE_W);

  // virtio mmio disk interface
  kvmmap(kpgtbl, VIRTIO0, VIRTIO0, PGSIZE, PTE_R | PTE_W);

  // PLIC
  kvmmap(kpgtbl, PLIC, PLIC, 0x4000000, PTE_R | PTE_W);

  // map kernel text executable and read-only.
  kvmmap(kpgtbl, KERNBASE, KERNBASE, (uint64)etext-KERNBASE, PTE_R | PTE_X);

  // map kernel data and the physical RAM we'll make use of.
  kvmmap(kpgtbl, (uint64)etext, (uint64)etext, PHYSTOP-(uint64)etext, PTE_R | PTE_W);

  // map the trampoline for trap entry/exit to
  // the highest virtual address in the kernel.
  kvmmap(kpgtbl, TRAMPOLINE, (uint64)trampoline, PGSIZE, PTE_R | PTE_X);

  // allocate and map a kernel stack for each process.
  proc_mapstacks(kpgtbl);
  
  return kpgtbl;
}

// add a mapping to the kernel page table.
// only used when booting.
// does not flush TLB or enable paging.
void
kvmmap(pagetable_t kpgtbl, uint64 va, uint64 pa, uint64 sz, int perm)
{
  if(mappages(kpgtbl, va, sz, pa, perm) != 0)
    panic("kvmmap");
}
// Initialize the kernel_pagetable, shared by all CPUs.
void
kvminit(void)
{
  kernel_pagetable = kvmmake();
}

// Switch the current CPU's h/w page table register to
// the kernel's page table, and enable paging.
void
kvminithart()
{
  // wait for any previous writes to the page table memory to finish.
  sfence_vma();

  w_satp(MAKE_SATP(kernel_pagetable));

  // flush stale entries from the TLB.
  sfence_vma();
}

// Return the address of the PTE in page table pagetable
// that corresponds to virtual address va.  If alloc!=0,
// create any required page-table pages.
//
// The risc-v Sv39 scheme has three levels of page-table
// pages. A page-table page contains 512 64-bit PTEs.
// A 64-bit virtual address is split into five fields:
//   39..63 -- must be zero.
//   30..38 -- 9 bits of level-2 index.
//   21..29 -- 9 bits of level-1 index.
//   12..20 -- 9 bits of byte offset within the page.
pte_t *
walk(pagetable_t pagetable, uint64 va, int alloc)
{
  if(va >= MAXVA)
    panic("walk");

  for(int level = 2; level > 0; level--) {
    pte_t *pte = &pagetable[PX(level, va)];
    if(*pte & PTE_V) {
      pagetable = (pagetable_t)PTE2PA(*pte);
    } else {
      if(!alloc || (pagetable = (pde_t*)kalloc()) == 0)
        return 0;
      memset(pagetable, 0, PGSIZE);
      *pte = PA2PTE(pagetable) | PTE_V;
    }
  }
  return &pagetable[PX(0, va)];
}

// Look up a virtual address, return the physical address,
// or 0 if not mapped.
// Can only be used to look up user pages.
uint64
walkaddr(pagetable_t pagetable, uint64 va)
{
  pte_t *pte;
  uint64 pa;

  if(va >= MAXVA)
    return 0;

  pte = walk(pagetable, va, 0);
  if(pte == 0)
    return 0;
  if((*pte & PTE_V) == 0)
    return 0;
  if((*pte & PTE_U) == 0)
    return 0;
  pa = PTE2PA(*pte);
  return pa;
}

// Create PTEs for virtual addresses starting at va that refer to
// physical addresses starting at pa.
// va and size MUST be page-aligned.
// Returns 0 on success, -1 if walk() couldn't
// allocate a needed page-table page.
int
mappages(pagetable_t pagetable, uint64 va, uint64 size, uint64 pa, int perm)
{
  uint64 a, last;
  pte_t *pte;

  if((va % PGSIZE) != 0)
    panic("mappages: va not aligned");

  if((size % PGSIZE) != 0)
    panic("mappages: size not aligned");

  if(size == 0)
    panic("mappages: size");
  
  a = va;
  last = va + size - PGSIZE;
  for(;;){
    if((pte = walk(pagetable, a, 1)) == 0)
      return -1;
    if(*pte & PTE_V)
      panic("mappages: remap");
    *pte = PA2PTE(pa) | perm | PTE_V;
    if(a == last)
      break;
    a += PGSIZE;
    pa += PGSIZE;
  }
  return 0;
}

// create an empty user page table.
// returns 0 if out of memory.
pagetable_t
uvmcreate()
{
  pagetable_t pagetable;
  pagetable = (pagetable_t) kalloc();
  if(pagetable == 0)
    return 0;
  memset(pagetable, 0, PGSIZE);
  return pagetable;
}

// Forward declarations for static helpers used later in this file.
// Keep prototypes above uvmunmap to avoid implicit declarations.
static struct pageinfo *lookup_pageinfo(struct proc *p, uint64 va);
static void free_swap_slot(struct proc *p, int slot);

// Remove npages of mappings starting from va. va must be
// page-aligned. It's OK if the mappings don't exist.
// Optionally free the physical memory.
void
uvmunmap(pagetable_t pagetable, uint64 va, uint64 npages, int do_free)
{
  uint64 a;
  pte_t *pte;
  // Identify the owner process of this pagetable so we can clear its
  // demand-paging bookkeeping (swap slots, pageinfo) even when called
  // from a different context (e.g., parent freeing a child in wait()).
  struct proc *owner = 0;
  for(struct proc *pp = proc; pp < &proc[NPROC]; pp++){
    if(pp->pagetable == pagetable){ owner = pp; break; }
  }

  if((va % PGSIZE) != 0)
    panic("uvmunmap: not aligned");

  for(a = va; a < va + npages*PGSIZE; a += PGSIZE){
    pte = walk(pagetable, a, 0);
    // Always clear per-process bookkeeping even if the PTE is not present
    // (e.g., the page was swapped out and the PTE cleared).
    if(owner){
      struct pageinfo *pi = lookup_pageinfo(owner, a);
      if(pi){
        if(pi->state == 2 && pi->swap_slot >= 0){
          free_swap_slot(owner, pi->swap_slot);
        }
        pi->state = 0;
        pi->swap_slot = -1;
        pi->dirty = 0;
      }
    }

    if(pte == 0)
      continue;
    if((*pte & PTE_V) == 0)
      continue;
    if(do_free){
      uint64 pa = PTE2PA(*pte);
      kfree((void*)pa);
    }
    *pte = 0;
  }
}

// Allocate PTEs and physical memory to grow a process from oldsz to
// newsz, which need not be page aligned.  Returns new size or 0 on error.
uint64
uvmalloc(pagetable_t pagetable, uint64 oldsz, uint64 newsz, int xperm)
{
  char *mem;
  uint64 a;

  if(newsz < oldsz)
    return oldsz;

  oldsz = PGROUNDUP(oldsz);
  for(a = oldsz; a < newsz; a += PGSIZE){
    mem = kalloc();
    if(mem == 0){
      uvmdealloc(pagetable, a, oldsz);
      return 0;
    }
    memset(mem, 0, PGSIZE);
    if(mappages(pagetable, a, PGSIZE, (uint64)mem, PTE_R|PTE_U|xperm) != 0){
      kfree(mem);
      uvmdealloc(pagetable, a, oldsz);
      return 0;
    }
  }
  return newsz;
}

// Deallocate user pages to bring the process size from oldsz to
// newsz.  oldsz and newsz need not be page-aligned, nor does newsz
// need to be less than oldsz.  oldsz can be larger than the actual
// process size.  Returns the new process size.
uint64
uvmdealloc(pagetable_t pagetable, uint64 oldsz, uint64 newsz)
{
  if(newsz >= oldsz)
    return oldsz;

  if(PGROUNDUP(newsz) < PGROUNDUP(oldsz)){
    int npages = (PGROUNDUP(oldsz) - PGROUNDUP(newsz)) / PGSIZE;
    uvmunmap(pagetable, PGROUNDUP(newsz), npages, 1);
  }
  // Reclaim any now-empty intermediate page-table pages to avoid leaking
  // kalloc()'d page tables across growth/shrink cycles.
  free_empty_pagetables_r(pagetable);
  return newsz;
}

// Recursively free page-table pages.
// All leaf mappings must already have been removed.
void
freewalk(pagetable_t pagetable)
{
  // there are 2^9 = 512 PTEs in a page table.
  for(int i = 0; i < 512; i++){
    pte_t pte = pagetable[i];
    if((pte & PTE_V) && (pte & (PTE_R|PTE_W|PTE_X)) == 0){
      // this PTE points to a lower-level page table.
      uint64 child = PTE2PA(pte);
      freewalk((pagetable_t)child);
      pagetable[i] = 0;
    } else if(pte & PTE_V){
      panic("freewalk: leaf");
    }
  }
  kfree((void*)pagetable);
}

// Free user memory pages,
// then free page-table pages.
void
uvmfree(pagetable_t pagetable, uint64 sz)
{
  if(sz > 0)
    uvmunmap(pagetable, 0, PGROUNDUP(sz)/PGSIZE, 1);
  freewalk(pagetable);
}

// Given a parent process's page table, copy
// its memory into a child's page table.
// Copies both the page table and the
// physical memory.
// returns 0 on success, -1 on failure.
// frees any allocated pages on failure.
int
uvmcopy(pagetable_t old, pagetable_t new, uint64 sz)
{
  pte_t *pte;
  uint64 pa, i;
  uint flags;
  char *mem;

  for(i = 0; i < sz; i += PGSIZE){
    if((pte = walk(old, i, 0)) == 0)
      continue;   // page table entry hasn't been allocated
    if((*pte & PTE_V) == 0)
      continue;   // physical page hasn't been allocated
    pa = PTE2PA(*pte);
    flags = PTE_FLAGS(*pte);
    if((mem = kalloc()) == 0)
      goto err;
    memmove(mem, (char*)pa, PGSIZE);
    if(mappages(new, i, PGSIZE, (uint64)mem, flags) != 0){
      kfree(mem);
      goto err;
    }
  }
  return 0;

 err:
  uvmunmap(new, 0, i / PGSIZE, 1);
  return -1;
}

// mark a PTE invalid for user access.
// used by exec for the user stack guard page.
void
uvmclear(pagetable_t pagetable, uint64 va)
{
  pte_t *pte;
  
  pte = walk(pagetable, va, 0);
  if(pte == 0)
    panic("uvmclear");
  *pte &= ~PTE_U;
}

// Copy from kernel to user.
// Copy len bytes from src to virtual address dstva in a given page table.
// Return 0 on success, -1 on error.
int
copyout(pagetable_t pagetable, uint64 dstva, char *src, uint64 len)
{
  uint64 n, va0, pa0;
  pte_t *pte;

  while(len > 0){
    va0 = PGROUNDDOWN(dstva);
    if(va0 >= MAXVA)
      return -1;
    pa0 = walkaddr(pagetable, va0);
    if(pa0 == 0) {
      // Only attempt to fault-in if the VA is within the current proc's range.
      struct proc *p = myproc();
      int can_fault = 0;
      if(p && p->pagetable == pagetable){
  uint64 sz_max = (p->sz == 0) ? 0 : PGROUNDDOWN(p->sz - 1);
  uint64 stk_max = (p->stacktop == 0) ? 0 : PGROUNDDOWN(p->stacktop - 1);
  uint64 upper = sz_max > stk_max ? sz_max : stk_max;
  int in_exec = 0;
        for(int i=0;i<p->nsegs;i++){
          uint64 s=p->segs[i].va, e=s+p->segs[i].memsz;
          if(va0>=s && va0<e){ in_exec=1; break; }
        }
  int in_stack = (va0 >= p->stackbase && va0 < p->stacktop);
  int in_heap = (!in_exec && !in_stack && va0>=p->heap_start && va0 <= upper);
  can_fault = (in_exec || in_stack || in_heap);
      }
      if(!can_fault)
        return -1;
      if((pa0 = vmfault(pagetable, va0, 0)) == 0)
        return -1;
    }

    pte = walk(pagetable, va0, 0);
    // forbid copyout over read-only user text pages.
    if((*pte & PTE_W) == 0)
      return -1;
      
    n = PGSIZE - (dstva - va0);
    if(n > len)
      n = len;
    memmove((void *)(pa0 + (dstva - va0)), src, n);

    len -= n;
    src += n;
    dstva = va0 + PGSIZE;
  }
  return 0;
}

// Copy from user to kernel.
// Copy len bytes to dst from virtual address srcva in a given page table.
// Return 0 on success, -1 on error.
int
copyin(pagetable_t pagetable, char *dst, uint64 srcva, uint64 len)
{
  uint64 n, va0, pa0;

  while(len > 0){
    va0 = PGROUNDDOWN(srcva);
    pa0 = walkaddr(pagetable, va0);
    if(pa0 == 0) {
      // Only attempt to fault-in if the VA is within the current proc's range.
      struct proc *p = myproc();
      int can_fault = 0;
      if(p && p->pagetable == pagetable){
  uint64 sz_max = (p->sz == 0) ? 0 : PGROUNDDOWN(p->sz - 1);
  uint64 stk_max = (p->stacktop == 0) ? 0 : PGROUNDDOWN(p->stacktop - 1);
  uint64 upper = sz_max > stk_max ? sz_max : stk_max;
        int in_exec = 0;
        for(int i=0;i<p->nsegs;i++){
          uint64 s=p->segs[i].va, e=s+p->segs[i].memsz;
          if(va0>=s && va0<e){ in_exec=1; break; }
        }
  int in_stack = (va0 >= p->stackbase && va0 < p->stacktop);
  int in_heap = (!in_exec && !in_stack && va0>=p->heap_start && va0 <= upper);
        can_fault = (in_exec || in_stack || in_heap);
      }
      if(!can_fault)
        return -1;
      if((pa0 = vmfault(pagetable, va0, 0)) == 0)
        return -1;
    }
    n = PGSIZE - (srcva - va0);
    if(n > len)
      n = len;
    memmove(dst, (void *)(pa0 + (srcva - va0)), n);

    len -= n;
    dst += n;
    srcva = va0 + PGSIZE;
  }
  return 0;
}

// Copy a null-terminated string from user to kernel.
// Copy bytes to dst from virtual address srcva in a given page table,
// until a '\0', or max.
// Return 0 on success, -1 on error.
int
copyinstr(pagetable_t pagetable, char *dst, uint64 srcva, uint64 max)
{
  uint64 n, va0, pa0;
  int got_null = 0;
  struct proc *pr = myproc();

  while(got_null == 0 && max > 0){
    va0 = PGROUNDDOWN(srcva);
    pa0 = walkaddr(pagetable, va0);
    if(pa0 == 0){
      if(va0 >= MAXVA)
        return -1;
      int can_fault = 0;
      if(pr && pr->pagetable == pagetable){
        int in_exec = 0;
        for(int i=0;i<pr->nsegs;i++){
          uint64 s=pr->segs[i].va, e=s+pr->segs[i].memsz;
          if(va0>=s && va0<e){ in_exec=1; break; }
        }
  int in_stack = (va0 >= pr->stackbase && va0 < pr->stacktop);
  // For string arguments, do not fault-in heap pages pointed by random user pointers.
  // Only fault-in if the address is within exec segments or the current stack window.
  can_fault = (in_exec || in_stack);
      }
      if(!can_fault)
        return -1;
      if((pa0 = vmfault(pagetable, va0, 0)) == 0)
        return -1;
    }
    n = PGSIZE - (srcva - va0);
    if(n > max)
      n = max;

    char *pp = (char *) (pa0 + (srcva - va0));
    while(n > 0){
      if(*pp == '\0'){
        *dst = '\0';
        got_null = 1;
        break;
      } else {
        *dst = *pp;
      }
      --n;
      --max;
      pp++;
      dst++;
    }

    srcva = va0 + PGSIZE;
  }
  if(got_null){
    return 0;
  } else {
    return -1;
  }
}

// Page replacement algorithm selection
// PAGE_REPL_ALGO: 0=FIFO (default), 1=LIFO
#ifndef PAGE_REPL_ALGO
#define PAGE_REPL_ALGO 0
#endif

static inline const char*
algo_str(void)
{
  return (PAGE_REPL_ALGO==1) ? "LIFO" : "FIFO";
}

int
ismapped(pagetable_t pagetable, uint64 va)
{
  pte_t *pte = walk(pagetable, va, 0);
  if (pte == 0) {
    return 0;
  }
  if (*pte & PTE_V){
    return 1;
  }
  return 0;
}

// FIFO victim selection: prefer the oldest clean page, then oldest overall.
static int find_victim_fifo(struct proc *p, int *index_out){
  int best_clean_idx = -1;
  int best_clean_seq = 0x7fffffff;
  for(int i=0;i<p->npages_tracked;i++){
    if(p->pages[i].state == 1 && p->pages[i].dirty == 0){
      if(p->pages[i].seq < best_clean_seq){
        best_clean_seq = p->pages[i].seq;
        best_clean_idx = i;
      }
    }
  }
  if(best_clean_idx >= 0){ *index_out = best_clean_idx; return 1; }

  int best_idx = -1;
  int best_seq = 0x7fffffff;
  for(int i=0;i<p->npages_tracked;i++){
    if(p->pages[i].state == 1){
      if(p->pages[i].seq < best_seq){
        best_seq = p->pages[i].seq;
        best_idx = i;
      }
    }
  }
  if(best_idx >=0){ *index_out = best_idx; return 1; }
  return 0;
}

// LIFO victim selection: prefer the newest clean page, then newest overall.
static int find_victim_lifo(struct proc *p, int *index_out){
  int best_clean_idx = -1;
  int best_clean_seq = -1;
  for(int i=0;i<p->npages_tracked;i++){
    if(p->pages[i].state == 1 && p->pages[i].dirty == 0){
      if(p->pages[i].seq > best_clean_seq){
        best_clean_seq = p->pages[i].seq;
        best_clean_idx = i;
      }
    }
  }
  if(best_clean_idx >= 0){ *index_out = best_clean_idx; return 1; }

  int best_idx = -1;
  int best_seq = -1;
  for(int i=0;i<p->npages_tracked;i++){
    if(p->pages[i].state == 1){
      if(p->pages[i].seq > best_seq){
        best_seq = p->pages[i].seq;
        best_idx = i;
      }
    }
  }
  if(best_idx >=0){ *index_out = best_idx; return 1; }
  return 0;
}

static int find_victim(struct proc *p, int *index_out){
  if(PAGE_REPL_ALGO==1){
    return find_victim_lifo(p, index_out);
  } else {
    return find_victim_fifo(p, index_out);
  }
}

static int alloc_swap_slot(struct proc *p){
  for(int i=0;i<MAX_SWAP_PAGES;i++) if(!p->swap_used[i]) { p->swap_used[i]=1; p->swap_used_count++; return i; }
  return -1;
}
static void free_swap_slot(struct proc *p, int slot){ if(slot>=0 && slot<MAX_SWAP_PAGES && p->swap_used[slot]){ p->swap_used[slot]=0; p->swap_used_count--; }}

// No hardware dirty bit; rely on software tracking when write fault occurs.
// Keep function for symmetry; nothing to do here currently.
static void update_dirty(pagetable_t pt, struct pageinfo *pi){
  (void)pt; (void)pi;
}

// Recursively clear and free any child page-table pages that contain no
// valid leaf PTEs. Returns 1 if the given page table is empty after cleanup,
// otherwise 0. The caller should not free the top-level page table here.
static int
free_empty_pagetables_r(pagetable_t pagetable)
{
  int empty = 1;
  for(int i = 0; i < 512; i++){
    pte_t pte = pagetable[i];
    if(pte & PTE_V){
      if((pte & (PTE_R|PTE_W|PTE_X)) == 0){
        // Non-leaf; recurse into child page table
        pagetable_t child = (pagetable_t)PTE2PA(pte);
        if(free_empty_pagetables_r(child)){
          kfree((void*)child);
          pagetable[i] = 0;
        } else {
          empty = 0;
        }
      } else {
        // Leaf mapping exists
        empty = 0;
      }
    }
  }
  return empty;
}

// Public wrapper to reclaim any empty intermediate page-table pages.
void
vm_reclaim_empty_pagetables(pagetable_t pagetable)
{
  (void)free_empty_pagetables_r(pagetable);
}

// Revert to simple swapout_page: frees physical memory and updates state; no page stealing
static int swapout_page(struct proc *p, int idx){
  struct pageinfo *pi = &p->pages[idx];
  update_dirty(p->pagetable, pi);
  pte_t *pte = walk(p->pagetable, pi->va, 0);
  if(!pte || (*pte & PTE_V)==0) return -1;
  int was_dirty = pi->dirty;
  printf("[pid %d] EVICT  va=0x%lx state=%s\n", p->pid, pi->va, was_dirty?"dirty":"clean");
  if(!was_dirty){
    printf("[pid %d] DISCARD va=0x%lx\n", p->pid, pi->va);
    uint64 pa = PTE2PA(*pte);
    kfree((void*)pa);
    *pte = 0;
    pi->state = 0; // unmapped
    return 0;
  } else {
    if(p->swapip==0){
      // lazily create per-process swap file /pgswpXXXXX
      char fname[32];
      int pidtmp = p->pid;
      safestrcpy(fname, "/pgswp00000", sizeof(fname));
      fname[11] = '\0';
      for(int k=0;k<5;k++){ int d = pidtmp % 10; pidtmp/=10; fname[10-k] = '0'+d; }
      begin_op();
      char leaf[DIRSIZ];
      struct inode *dp = nameiparent(fname, leaf);
      if(dp){
        ilock(dp);
        struct inode *nip = dirlookup(dp, leaf, 0);
        if(!nip){
          nip = ialloc(dp->dev, T_FILE);
          if(nip){ ilock(nip); nip->major=0; nip->minor=0; nip->nlink=1; iupdate(nip);
            if(dirlink(dp, leaf, nip->inum) < 0){ nip->nlink=0; iupdate(nip); iunlockput(nip); nip=0; }
            else { iunlock(nip); }
          }
        } else {
          iunlock(nip);
        }
        iunlockput(dp);
        p->swapip = nip;
      }
      end_op();
    }
  if(p->swapip==0){ printf("[pid %d] SWAPFULL\n[pid %d] KILL swap-exhausted\n", p->pid, p->pid); return -1; }
  int slot = (pi->swap_slot >= 0) ? pi->swap_slot : alloc_swap_slot(p);
  if(slot < 0){ printf("[pid %d] SWAPFULL\n[pid %d] KILL swap-exhausted\n", p->pid, p->pid); return -1; }
    // write page to swap file
    begin_op(); ilock(p->swapip);
    int wn = writei(p->swapip, 0, PTE2PA(*pte), slot*PGSIZE, PGSIZE);
    iunlock(p->swapip); end_op();
    if(wn != PGSIZE){
      // Failed to persist page fully; treat as swap capacity failure
      printf("[pid %d] SWAPFULL\n[pid %d] KILL swap-exhausted\n", p->pid, p->pid);
      return -1;
    }
    printf("[pid %d] SWAPOUT va=0x%lx slot=%d\n", p->pid, pi->va, slot);
    uint64 pa = PTE2PA(*pte);
    kfree((void*)pa);
    *pte = 0; // invalidate
    pi->state = 2; // swapped
    pi->swap_slot = slot;
    return 0;
  }
}

static struct pageinfo *lookup_pageinfo(struct proc *p, uint64 va){
  for(int i=0;i<p->npages_tracked;i++) if(p->pages[i].va==va) return &p->pages[i];
  return 0;
}

static struct pageinfo *record_pageinfo(struct proc *p, uint64 va){
  struct pageinfo *pi = lookup_pageinfo(p, va);
  if(pi) return pi;
  if(p->npages_tracked >= MAX_TRACKED_PAGES) return 0;
  pi = &p->pages[p->npages_tracked++];
  pi->va = va; pi->seq = p->next_fifo_seq++; pi->state = 1; pi->dirty=0; pi->swap_slot=-1;
  DP_PRINT("[pid %d] RESIDENT va=0x%lx seq=%d\n", p->pid, va, pi->seq);
  return pi;
}

// Clear all demand-paging bookkeeping for a process and free any swap slots
// referenced by tracked pages. Does not modify PTEs or physical memory; this
// is safe to call during kexit() before freeing the pagetable.
void
clear_all_pageinfo(struct proc *p)
{
  if(p == 0) return;
  for(int i = 0; i < p->npages_tracked; i++){
    struct pageinfo *pi = &p->pages[i];
    if(pi->state == 2 && pi->swap_slot >= 0){
      free_swap_slot(p, pi->swap_slot);
    }
    pi->state = 0;
    pi->swap_slot = -1;
    pi->dirty = 0;
  }
  // Optional: reset tracking counters
  p->npages_tracked = 0;
  p->next_fifo_seq = 1;
}

uint64
vmfault(pagetable_t pagetable, uint64 va, int access_type)
{
  uint64 mem;
  struct proc *p = myproc();
  int iswrite = (access_type==1); int isexecacc=(access_type==2);
  const char *access = isexecacc?"exec": (iswrite?"write":"read");
  int nested = p->in_fault;
  if(!nested) p->in_fault=1;
  va = PGROUNDDOWN(va);
  // Allow faults within the process address space. p->sz may not include
  // the current stack pages (lazy setup), so include stacktop when computing
  // an upper bound.
  uint64 sz_max = (p->sz == 0) ? 0 : PGROUNDDOWN(p->sz - 1);
  uint64 stk_max = (p->stacktop == 0) ? 0 : PGROUNDDOWN(p->stacktop - 1);
  uint64 upper = sz_max > stk_max ? sz_max : stk_max;
  if(va > upper){ if(!nested){ p->in_fault=0; } printf("[pid %d] PAGEFAULT va=0x%lx access=%s cause=invalid\n", p->pid, va, access); printf("[pid %d] KILL invalid-access va=0x%lx access=%s\n", p->pid, va, access); return 0; }
  // classification
  int isexec=0,isstack=0,isheap=0; struct segdesc *sd=0; for(int i=0;i<p->nsegs;i++){ uint64 start=p->segs[i].va; uint64 end=start+p->segs[i].memsz; if(va>=start && va<end){ isexec=1; sd=&p->segs[i]; break; }}
  // Only the actual stack range [stackbase, stacktop) is valid user memory.
  // The guard page just below stackbase is mapped non-user and must fault.
  isstack = (va >= p->stackbase && va < p->stacktop);
  isheap = (!isexec && !isstack && va>=p->heap_start && va <= upper);
  if(!isexec && !isstack && !isheap){ if(!nested){ p->in_fault=0;} printf("[pid %d] PAGEFAULT va=0x%lx access=%s cause=invalid\n", p->pid, va, access); printf("[pid %d] KILL invalid-access va=0x%lx access=%s\n", p->pid, va, access); return 0; }
  struct pageinfo *pi_exist = lookup_pageinfo(p, va);
  const char *cause = isexec?"exec": (isstack?"stack":"heap");
  if(pi_exist && pi_exist->state==2){ cause = "swap"; }
  if(!nested) DP_PRINT("[pid %d] PAGEFAULT va=0x%lx access=%s cause=%s\n", p->pid, va, access, cause);

  // If there's already a mapping, handle permission faults and avoid remap.
  pte_t *pte_existing = walk(pagetable, va, 0);
  if(pte_existing && (*pte_existing & PTE_V)){
    // User access to a non-user PTE is invalid (e.g., guard page).
    if(((*pte_existing & PTE_U) == 0)){
      // Do NOT upgrade guard or kernel-only mappings to user: fault is fatal.
      printf("[pid %d] KILL invalid-access va=0x%lx access=%s\n", p->pid, va, access);
      if(!nested) p->in_fault=0;
      return 0;
    }
    // Executing from a non-executable region/page should kill the process.
    if(isexecacc && ((*pte_existing & PTE_X) == 0)){
      printf("[pid %d] KILL invalid-exec va=0x%lx\n", p->pid, va);
      if(!nested) p->in_fault=0;
      return 0;
    }
    // Writing to a non-writable page (e.g., text) is invalid in this setup.
    if(iswrite && ((*pte_existing & PTE_W) == 0)){
      printf("[pid %d] KILL write-to-ro va=0x%lx\n", p->pid, va);
      if(!nested) p->in_fault=0;
      return 0;
    }
    // Reading from a non-readable page is invalid.
    if(!iswrite && !isexecacc && ((*pte_existing & PTE_R) == 0)){
      printf("[pid %d] KILL read-to-noacc va=0x%lx\n", p->pid, va);
      if(!nested) p->in_fault=0;
      return 0;
    }
    // Otherwise, mapping exists; just return its physical address.
    uint64 pa_exist = PTE2PA(*pte_existing);
    if(!nested) p->in_fault=0;
    return pa_exist;
  }

  int memfull_logged = 0;
  // Ensure page-table path can be created; evict on OOM
  while(walk(pagetable, va, 1) == 0){
    if(!memfull_logged){ printf("[pid %d] MEMFULL\n", p->pid); memfull_logged=1; }
  int victim_idx; if(!find_victim(p, &victim_idx)){ printf("[pid %d] KILL invalid-access va=0x%lx access=%s\n", p->pid, va, access); if(!nested) p->in_fault=0; return 0; }
    struct pageinfo *victim = &p->pages[victim_idx];
  DP_PRINT("[pid %d] VICTIM va=0x%lx seq=%d algo=%s\n", p->pid, victim->va, victim->seq, algo_str());
    if(swapout_page(p, victim_idx) < 0){ if(!nested) p->in_fault=0; return 0; }
  }

  // Allocate the data page; evict on OOM until success
  while((mem = (uint64)kalloc()) == 0){
    if(!memfull_logged){ printf("[pid %d] MEMFULL\n", p->pid); memfull_logged=1; }
  int victim_idx; if(!find_victim(p, &victim_idx)){ printf("[pid %d] KILL invalid-access va=0x%lx access=%s\n", p->pid, va, access); if(!nested) p->in_fault=0; return 0; }
    struct pageinfo *victim = &p->pages[victim_idx];
  DP_PRINT("[pid %d] VICTIM va=0x%lx seq=%d algo=%s\n", p->pid, victim->va, victim->seq, algo_str());
    if(swapout_page(p, victim_idx) < 0){ if(!nested) p->in_fault=0; return 0; }
  }
  memset((void*)mem, 0, PGSIZE);
  int perm = PTE_R|PTE_U|PTE_W;
  if(isexec){ perm = PTE_R | sd->perm | PTE_U; }
  if(!isexec){
    // For heap/stack, always map RW so future writes don't fault with RO.
    perm |= PTE_W;
  }

  // Determine action but defer logging until mapping succeeds.
  int action = 0; // 0=ALLOC/LOADEXEC (distinguished below), 2=SWAPIN
  int swap_slot = -1;
  if(pi_exist && pi_exist->state==2){
    // swapped page: read now into mem
    int slot = pi_exist->swap_slot;
    begin_op(); ilock(p->swapip);
    int rn = readi(p->swapip, 0, mem, slot*PGSIZE, PGSIZE);
    iunlock(p->swapip); end_op();
    if(rn != PGSIZE){
      printf("[pid %d] KILL swap-exhausted\n", p->pid);
      return 0;
    }
  swap_slot = slot; action = 2;
  } else if(isexec){
    // For executable segments under lazy mapping, read file page now.
    struct segdesc *sd = 0;
    for(int i=0;i<p->nsegs;i++){
      uint64 s=p->segs[i].va, e=s+p->segs[i].memsz; if(va>=s && va<e){ sd=&p->segs[i]; break; }
    }
    if(sd && p->execip){
      uint64 pageoff = va - sd->va; if(pageoff < sd->filesz){ uint64 remain = sd->filesz - pageoff; if(remain>PGSIZE) remain=PGSIZE; ilock(p->execip); readi(p->execip,0,mem, sd->fileoff+pageoff, remain); iunlock(p->execip); if(remain<PGSIZE) memset((char*)mem+remain,0,PGSIZE-remain); }
      action = 1; // LOADEXEC
    } else {
      action = 0; // default zero page
    }
  } else {
    action = 0; // heap/stack zero alloc already zeroed
  }

  // Map the page; if mapping fails (needs another PT page), evict and retry
  for(;;){
    if(mappages(p->pagetable, va, PGSIZE, mem, perm) == 0)
      break;
    if(!memfull_logged){ printf("[pid %d] MEMFULL\n", p->pid); memfull_logged=1; }
  int victim_idx; if(!find_victim(p, &victim_idx)){ kfree((void*)mem); printf("[pid %d] KILL invalid-access va=0x%lx access=%s\n", p->pid, va, access); if(!nested) p->in_fault=0; return 0; }
    struct pageinfo *victim = &p->pages[victim_idx];
  printf("[pid %d] VICTIM va=0x%lx seq=%d algo=%s\n", p->pid, victim->va, victim->seq, algo_str());
    if(swapout_page(p, victim_idx) < 0){ kfree((void*)mem); if(!nested) p->in_fault=0; return 0; }
    // ensure PT path exists now
    while(walk(pagetable, va, 1) == 0){
      if(!memfull_logged){ printf("[pid %d] MEMFULL\n", p->pid); memfull_logged=1; }
  if(!find_victim(p, &victim_idx)){ kfree((void*)mem); printf("[pid %d] KILL invalid-access va=0x%lx access=%s\n", p->pid, va, access); if(!nested) p->in_fault=0; return 0; }
      victim = &p->pages[victim_idx];
  printf("[pid %d] VICTIM va=0x%lx seq=%d algo=%s\n", p->pid, victim->va, victim->seq, algo_str());
      if(swapout_page(p, victim_idx) < 0){ kfree((void*)mem); if(!nested) p->in_fault=0; return 0; }
    }
  }

  // Log bring-resident action and update pageinfo bookkeeping.
  if(action==2){
  DP_PRINT("[pid %d] SWAPIN va=0x%lx slot=%d\n", p->pid, va, swap_slot);
  pi_exist->state=1; /* retain swap_slot for reuse */ pi_exist->seq = p->next_fifo_seq++; DP_PRINT("[pid %d] RESIDENT va=0x%lx seq=%d\n", p->pid, va, pi_exist->seq); if(iswrite) pi_exist->dirty=1; else if(isexecacc) pi_exist->dirty=0;
  } else if(action==1){ // LOADEXEC
  DP_PRINT("[pid %d] LOADEXEC va=0x%lx\n", p->pid, va);
    struct pageinfo *pi = (pi_exist && pi_exist->state!=2)? pi_exist : record_pageinfo(p, va);
    if(pi) pi->dirty=0;
  } else { // ALLOC (heap/stack)
    DP_PRINT("[pid %d] ALLOC va=0x%lx\n", p->pid, va);
    struct pageinfo *pi = (pi_exist && pi_exist->state!=2)? pi_exist : record_pageinfo(p, va);
    if(pi && iswrite) pi->dirty=1;
  }

  if(!nested) p->in_fault=0;
  return mem;
}
