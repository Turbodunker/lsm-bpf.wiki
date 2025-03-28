# CVE-2022-0847 - Dirtypipe
[Write-up by Max Kellerman](https://dirtypipe.cm4all.com/)

Some notes on the process:
Took a while to get a vulnerable kernel working, with necesarry CONFIG parameters set and also supported necessary BPF functionality.
Landed on 5.15.24, one patch before the vulnerability was patched for 5.15.
Initial test was quite straight forward. Just block the syscall. The system was surprisingly stable, however this didn't seem very interesting and also overly restrictive. 
Other continuously running processes, like XOrg, uses splice occasionally, but those calls do not trigger the file_permission hook, however any user-space applications that want to use splice will be blocked. 

I thought of a solution that checks for the PIPE_BUF_FLAG_CAN_MERGE on at least one of the pipe buffers would both make the patch less restrictive, and enable me to show off more of LSM BPF what can do. 

A long time was spent wondering why the pipe passed to the splice call in the poc did not have the flag set. Later I found out that because the pipe is empty at the time the file_permission hook is triggered, there are no active buffers, and therefore the flag is not set. Since there is no lsm hook for checking context after the syscall(there is an annoying trend of lsm hooks only being set at the start of a given operation, but not right after it's completed...), I had to use a tracepoint function for sys_exit_splice. At this point, the pipe has 1 byte in it, so one buffer is active with the flag set. I had to use two maps: values(pid, pipe) and blockme(pid, pid). The first map is updated at the end of file_permission hook in the case of a splice syscall. We record the pid(should probably use tgid instead of pid, so one cannot fork to a new process id after the splice syscall), and return 0. Then when the syscall is about to exit, we lookup the pid and retrieve the pointer to the pipe and check the first buffers flags. If this is CAN_MERGE, then we put the pid in the blockme map. The next time file_permission hook is triggered we check(in fact we always check this as the first part of file_permission hook), if the this tasks pid is in the blockme map. We remove the pid from the map and block the operation. Unfortunatly this does not print a message "operation not permitted" to user-space, I have no clue why. The follow is the code 
```c
SEC("tracepoint/syscalls/sys_exit_splice")
int trace_splice_exit(struct trace_event_raw_sys_exit *ctx){
	unsigned int pid = bpf_get_current_pid_tgid() >> 32; 
	struct pipe_inode_info **pipe_ptr = bpf_map_lookup_elem(&values, &pid);
	if (!pipe_ptr || !*pipe_ptr) {
	    bpf_printk("FILE no pipe_inode_info pointer");
	    return 0;
	}
	
	struct pipe_inode_info *pipe = *pipe_ptr;
	unsigned int flags = BPF_CORE_READ(pipe, bufs, flags);
	if(flags & PIPE_BUF_FLAG_CAN_MERGE){
		bpf_printk("FILE CAN_MERGE FLAG FOUND, BLOCKING NEXT READ/WRITE OP");
		bpf_map_update_elem(&blockme, &pid, &pid, BPF_ANY);
	}
	return 0;
}

SEC("lsm/file_permission")
int BPF_PROG(patch_dirtypipe, struct file *file, int mask)
{
    struct pt_regs *regs;
    struct task_struct *task;
    int syscall;
    struct pipe_inode_info *pipe;

    task = bpf_get_current_task_btf();
    regs = (struct pt_regs *) bpf_task_pt_regs(task);
    syscall = regs->orig_ax;


    unsigned int pid = bpf_get_current_pid_tgid() >> 32;
    void *ptr = bpf_map_lookup_elem(&blockme, &pid);
    int checkme = 0;
	if (ptr) {
		checkme = *(int *)ptr;
		if(checkme == pid){
			bpf_map_delete_elem(&blockme, &pid);
			return -EPERM;
		}
	}

    if (syscall != SPLICE_SYSCALL){
	    return 0;
    }

    unsigned long fd_out = PT_REGS_PARM3_CORE(regs);
    struct files_struct *files;
    struct fdtable *fdt;
    unsigned int max_fds;

    files = BPF_CORE_READ(task, files);
	if(!files) {
		return 0;
    }

    fdt = BPF_CORE_READ(files, fdt);
	if(!fdt) {
		return 0;
    }

	// The verifier must be pleased	
	max_fds = BPF_CORE_READ(fdt, max_fds);
	bpf_printk("MAX: %lu", max_fds);	
    if (fd_out < 0 || fd_out >= max_fds) {
        return 0; 
    }

    struct file **fd_array = BPF_CORE_READ(fdt, fd);  // Fetch fd array pointer
    if (!fd_array){
        return 0;
	}
	
	struct file *target_file = NULL;
	if (!(fd_out > 0 && fd_out <= max_fds)){
		bpf_printk("FILE FD OUT OF BOUNDS");
		return 0;
	}
	bpf_core_read(&target_file, sizeof(target_file), &fd_array[fd_out]);

	if(!target_file) {
		bpf_printk("FILE NOT FOUND");
		return 0;
    }

      
    pipe = BPF_CORE_READ(target_file, f_inode, i_pipe);
	if(!pipe) {
		bpf_printk("FILE PIPE NOT FOUND");
		return 0;
    }
    int ret = bpf_map_update_elem(&values, &pid, &pipe, BPF_ANY);

	if(ret < 0){
		bpf_printk("Values map is full! Reboot recommended\n");
		return -EPERM;
	}


    return 0;
}

char LICENSE[] SEC("license") = "GPL";


```


## Evaluation
Does this work well as a temporary solution for systems that can't patch their
kernel immediatly? This will of course depend on the use-case, specifically if
the system is running applications using splice for pipe buffers with the first
pipe buffer should be able to have the PIPE_BUF_FLAG_CAN_MERGE flag set. 
If applications needs to write to the pipe, filling it up, and then drain it 
again completely before using it in a splice call, then this solution will not
enable that. Furthermore the BPF program only checks the flags of the first
pipe buffer, and I have not gone in-depth with the possibility of skipping the 
first pipe buffer, and only have the flag set on remaining pipe buffers, which 
should in theory still enable this exploit, so this poc assumes that any attempt to exploit the vulnerability, will include the flag on at least the first pipe buffer. 

Another important caveat is that the
values map never deletes any entries, i.e. PID's associated with a
pipe_inode_info struct. This may be handled with another tracepoint just before
a process exits/is killed, that deletes the current pid from the values map,
but I have not investigated this due to time constraints. Currently the program simply throws an error if there are recorded
more than 10240 pids, and then recommends to reboot, as pinned maps are not
persistent through reboots. This is added to prevent a fork-bomb-like
workaround, ie. if userspace spawns 10241 exploit-processes then one of them should work. 
The tgid could also be used instead of pid to save some space in the
values map, but this has not been tested due to time-constraints. Since both
maps are hash-maps there is not expected to be significant performance loss as
the size of the map increases, which is also reflected in the performance
benchmark conducted in the next section. The map is only readable/writeable by
root, so any tampering with the map is expected to be difficult. 

Lastly the caveats of the file_permission hook still applies: if the file the
malicious actor wishes to write to is memory-mapped, we will not trigger the
hook. This is expected to be solved by re-using the code for the mmap_file hook.


## Performance
The performance was evaluated using 'perf stat -d', using a single script as the workload. The script can be found below. The workload will splice 1GB(1MB at a time) of data from the input file(generated by /dev/random) into a the write-part of a pipe. This call will trigger most of my program, except it will not have the PIPE_BUF_FLAG_CAN_MERGE flag set, as otherwise the program will block. The second call to splice will then read from the read-part of the pipe and splice into the outputfile. This part will exit faster in the file_permission hook, as fd_out(in terms of the splice call) is not a pipe, and therefore we return faster, and won't add an entry to the values map.
Finally we perform an arbitrary read on another file, to include some other I/O operation that will trigger the file_permission hook, but which is not a splice syscall. 
These three syscalls are made in a loop with 1000 iterations, where we transport 
1MB via two splice calls , and read 4kb of data from an arbitrary file, at each
iteration. 
I argue this is a representative workload as we trigger the file_permission hook
many times(at least 3k times), and this the where most of the code is inserted. Furthermore it contains two splice calls at each iteration of the loop, where one executes all instructions, while the other returns earlier. It also shows how the splice syscall can still be used for some use-cases, while the BPF program is loaded. 


```c
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <errno.h>
#include <sys/stat.h>
#include <sys/user.h>
#include <sys/time.h>


// read/write 1MB each iteration
#ifndef BUFFER_SIZE
#define BUFFER_SIZE (1024 * 1024)
#endif


int main(int argc, char **argv)
{
	if(argc != 1){
		fprintf(stderr, "this should not take arguments\n");
	}

	int fd_in, fd_out, fd_tmp, fd_pipe[2];

	fd_in = open("/home/mblom/randomFile", O_RDONLY);

	if(!fd_in){
		fprintf(stderr, "could not open input file\n");
		return EXIT_FAILURE;
	}


	// needed for random I/O operation to trigger file_permission hook
	fd_tmp = open("/home/mblom/readme", O_RDONLY);
	if(!fd_tmp){
		fprintf(stderr, "could not open input file\n");
		close(fd_in);
		return EXIT_FAILURE;
	}

	if(pipe(fd_pipe) == -1){
		fprintf(stderr, "could not create pipe\n");
		close(fd_in);
		close(fd_tmp);
		return EXIT_FAILURE;
	}


	fd_out = open("/home/mblom/outputFile", O_WRONLY);
	if(!fd_out){
		fprintf(stderr, "could not open output file");
		close(fd_pipe[0]);
		close(fd_pipe[1]);
		close(fd_in);
		close(fd_tmp);
		return EXIT_FAILURE;
	}
	loff_t loff_in = 0; 
	loff_t loff_out = 0; 
	static char* buffer[4096];
	for(int i = 0; i < 1000; i++){

		
		/*  first splice call to read 1MB of data into pipe without setting
			PIPE_BUF_FLAG_CAN_MERGE. This call will save the pid in values map
		*/
		long data_in = splice(fd_in, &loff_in, fd_pipe[1], NULL, BUFFER_SIZE, 0);

		if(data_in <= 0){
			fprintf(stderr, "splice 1 failed\n");
			return EXIT_FAILURE;
		}
		/*  second splice call to write data to output file. Since fd_out is
			not a pipe, we can exit in the BPF program faster and will not 
			expand the values map.
		*/
		long data_out = splice(fd_pipe[0], NULL, fd_out, NULL, data_in, 0);	
		if(data_out <= 0){
			fprintf(stderr, "splice 2 failed\n");
			return EXIT_FAILURE;
		}

		/* some read some random file to trigger file_permission hook */

		long data = read(fd_tmp, buffer, sizeof(buffer));
		if(data <= 0){
			fprintf(stderr, "read failed\n");
			return EXIT_FAILURE;
		}
	}
	close(fd_pipe[0]);
	close(fd_pipe[1]);
	close(fd_in);
	close(fd_tmp);
	close(fd_out);
	fprintf(stderr, "success!\n");
	return EXIT_SUCCESS;
}

```


The output of perf can be seen below, both with and without loading the program, as well as a case where the values map is almost full(when the program is loaded). 
The number of page-faults and context-switches would vary widely from run to run
so below is picked based on similar number of page-faults, while allowing the
context-switches to vary a bit. However, over many iterations the overall time 
elapsed would not vary significantly regardless of page-faults and
context-switches(never did I encounter a time elapsed over 0.1 seconds of any of
the 3 cases). There is a slight increase in the execution time when the values
map is almost full(9016 out of 10240 entries), but given it's a hash-map, any 
lookup will be done in constant time, so it makes sense it's barely noticable,
and I'd argue it's so slight to not warrent further investigation. Notably
there is no user-space time recorded without the case without the BPF program 
loaded. This is likely due to the BPF program using a user-space program to load
it and communicate with the hook-points.
The bench program uses the low-level versions of open/read and there are no CPU intensive operations in the benchmark itself, which is intentional as this program is
concerned with file I/O operations. Lastly the below output shows that the 
execution time is faster with the BPF program loaded and many more
context-switches. This however is a difference of ~0.0003 seconds, but it's 
worth noting that that it's possible for the BPF program case to run faster,
further emphazising that the loading the BPF program has no significant
performance impact.



### With patch_dirtypipe loaded:
 Performance counter stats for './bench':

             78.84 msec task-clock                #    0.980 CPUs utilized          
                16      context-switches          #  202.945 /sec                   
                 0      cpu-migrations            #    0.000 /sec                   
                56      page-faults               #  710.307 /sec                                                              
                 0      L1-dcache-loads           #    0.000 /sec                   
                 0      L1-dcache-load-misses     #    0.00% of all L1-dcache accesses                                        
       0.080446544 seconds time elapsed
       0.004001000 seconds user
       0.076037000 seconds sys

### Without patch_dirtypipe loaded
 Performance counter stats for './bench':

             79.10 msec task-clock                #    0.980 CPUs utilized          
                 5      context-switches          #   63.213 /sec                   
                 0      cpu-migrations            #    0.000 /sec                   
                54      page-faults               #  682.700 /sec                                                              
                 0      L1-dcache-loads           #    0.000 /sec                   
                 0      L1-dcache-load-misses     #    0.00% of all L1-dcache accesses                                       
       0.080716163 seconds time elapsed
       0.000000000 seconds user
       0.080513000 seconds sys

### Impact of large values map
With the map being almost full:

      root@ubuntu:/home/mblom# wc -l /sys/fs/bpf/values
      9016 /sys/fs/bpf/values
      root@ubuntu:/home/mblom# perf stat -d ./bench
      success!
      Performance counter stats for './bench':

             94.09 msec task-clock                #    0.987 CPUs utilized          
                 2      context-switches          #   21.256 /sec                   
                 0      cpu-migrations            #    0.000 /sec                   
                55      page-faults               #  584.540 /sec                                                                
                 0      L1-dcache-loads           #    0.000 /sec                   
                 0      L1-dcache-load-misses     #    0.00% of all L1-dcache accesses                                           
       0.095330525 seconds time elapsed
       0.003816000 seconds user
       0.091599000 seconds sys






