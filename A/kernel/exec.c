#include "types.h"
#include "param.h"
#include "memlayout.h"
#include "riscv.h"
#include "spinlock.h"
#include "proc.h"
#include "defs.h"
#include "elf.h"
#include "fs.h" // added for inode and file ops
#include "stat.h" // for T_FILE constant
#include "sleeplock.h"
#include "file.h" // for struct inode definition

// map ELF permissions to PTE permission bits.
int flags2perm(int flags)
{
    int perm = 0;
    if(flags & 0x1)
      perm = PTE_X;
    if(flags & 0x2)
      perm |= PTE_W;
    return perm;
}

//
// the implementation of the exec() system call
//
int
kexec(char *path, char **argv)
{
  char *s, *last;
  int i, off;
  uint64 argc, sz = 0, sp, ustack[MAXARG], stackbase;
  struct elfhdr elf;
  struct inode *ip;
  struct proghdr ph;
  pagetable_t pagetable = 0, oldpagetable;
  struct proc *p = myproc();

  begin_op();

  // Open the executable file.
  if((ip = namei(path)) == 0){
    end_op();
    return -1;
  }
  ilock(ip);

  // Read the ELF header.
  if(readi(ip, 0, (uint64)&elf, 0, sizeof(elf)) != sizeof(elf))
    goto bad;

  // Is this really an ELF file?
  if(elf.magic != ELF_MAGIC)
    goto bad;

  if((pagetable = proc_pagetable(p)) == 0)
    goto bad;

  // Prepare for LAZY mapping: just record segments; do not map or load now.
  p->nsegs = 0;
  p->next_fifo_seq = 1;
  p->npages_tracked = 0;
  p->swapip = 0;
  p->swap_used_count = 0;
  memset(p->swap_used, 0, sizeof(p->swap_used));
  for(i=0, off=elf.phoff; i<elf.phnum; i++, off+=sizeof(ph)){
    if(readi(ip, 0, (uint64)&ph, off, sizeof(ph)) != sizeof(ph))
      goto bad;
    if(ph.type != ELF_PROG_LOAD)
      continue;
    if(ph.memsz < ph.filesz)
      goto bad;
    if(ph.vaddr + ph.memsz < ph.vaddr)
      goto bad;
    if(ph.vaddr % PGSIZE != 0)
      goto bad;

    if(p->nsegs < MAXSEGS){
      p->segs[p->nsegs].va = ph.vaddr;
      p->segs[p->nsegs].filesz = ph.filesz;
      p->segs[p->nsegs].memsz = ph.memsz;
      p->segs[p->nsegs].fileoff = ph.off;
      p->segs[p->nsegs].perm = flags2perm(ph.flags);
      p->nsegs++;
    }
    // Advance sz to cover the segment's end; pages will be faulted in on demand.
    uint64 segend = ph.vaddr + ph.memsz;
    if(segend > sz)
      sz = segend;
  }

  // Keep the exec inode open for on-demand LOADEXEC in vmfault().
  iunlock(ip);
  end_op();
  p->execip = ip; // save reference (released in kexit())
  ip = 0;

  // Allocate stack pages only (guard + user stack)
  sz = PGROUNDUP(sz);
  p->heap_start = sz; // record heap start for demand paging classification
  uint64 sz1;
  // allocate stack pages eagerly (guard+stack) since stack faults logic limited
  if((sz1 = uvmalloc(pagetable, sz, sz + (USERSTACK+1)*PGSIZE, PTE_W)) == 0)
    goto bad;
  sz = sz1;
  uvmclear(pagetable, sz-(USERSTACK+1)*PGSIZE);
  sp = sz;
  stackbase = sp - USERSTACK*PGSIZE;

  // Copy argument strings into new stack, remember their
  // addresses in ustack[].
  for(argc = 0; argv[argc]; argc++) {
    if(argc >= MAXARG)
      goto bad;
    sp -= strlen(argv[argc]) + 1;
    sp -= sp % 16; // riscv sp must be 16-byte aligned
    if(sp < stackbase)
      goto bad;
    if(copyout(pagetable, sp, argv[argc], strlen(argv[argc]) + 1) < 0)
      goto bad;
    ustack[argc] = sp;
  }
  ustack[argc] = 0;

  // push a copy of ustack[], the array of argv[] pointers.
  sp -= (argc+1) * sizeof(uint64);
  sp -= sp % 16;
  if(sp < stackbase)
    goto bad;
  if(copyout(pagetable, sp, (char *)ustack, (argc+1)*sizeof(uint64)) < 0)
    goto bad;

  // a0 and a1 contain arguments to user main(argc, argv)
  // argc is returned via the system call return
  // value, which goes in a0.
  p->trapframe->a1 = sp;

  // Save program name for debugging.
  for(last=s=path; *s; s++)
    if(*s == '/')
      last = s+1;
  safestrcpy(p->name, last, sizeof(p->name));
    
  // Commit to the user image.
  oldpagetable = p->pagetable;
  uint64 oldsz = p->sz;
  p->pagetable = pagetable;
  // Track full user size so uvmfree can unmap all resident pages on exit.
  p->sz = sz;
  p->trapframe->epc = elf.entry;  // initial program counter = main
  p->trapframe->sp = sp; // initial stack pointer
  p->stackbase = stackbase;
  p->stacktop = sp;
  p->npages_tracked = 0;
  p->next_fifo_seq = 1;
  printf("[pid %d] INIT-LAZYMAP text=[0x%lx,0x%lx) data=[0x%lx,0x%lx) heap_start=0x%lx stack_top=0x%lx\n", p->pid,
         (p->nsegs>0? p->segs[0].va:0L), (p->nsegs>0? p->segs[0].va + p->segs[0].memsz:0L),
         (p->nsegs>1? p->segs[1].va:0L), (p->nsegs>1? p->segs[1].va + p->segs[1].memsz:0L),
         p->heap_start, p->trapframe->sp);
  proc_freepagetable(oldpagetable, oldsz);

  return argc; // this ends up in a0, the first argument to main(argc, argv)

 bad:
  if(pagetable)
    proc_freepagetable(pagetable, sz);
  if(ip){
    iunlockput(ip);
    end_op();
  }
  return -1;
}
