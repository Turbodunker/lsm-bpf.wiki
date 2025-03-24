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
struct {
 __uint(type, BPF_MAP_TYPE_HASH);
 __uint(max_entries, MAX_ENTRIES);
 __type(key, unsigned int);
 __type(value, unsigned long);
 __uint(pinning, LIBBPF_PIN_BY_NAME);
} values SEC(".maps");

struct {
 __uint(type, BPF_MAP_TYPE_HASH);
 __uint(max_entries, MAX_ENTRIES);
 __type(key, unsigned int);
 __type(value, unsigned int);
} blockme SEC(".maps");



SEC("tracepoint/syscalls/sys_exit_splice")
int trace_splice_exit(struct trace_event_raw_sys_exit *ctx){
	unsigned int pid = bpf_get_current_pid_tgid() >> 32; 
	bpf_printk("FILE in sys_exit_splice from %u", pid);
	struct pipe_inode_info **pipe_ptr = bpf_map_lookup_elem(&values, &pid);
	if (!pipe_ptr || !*pipe_ptr) {
	    bpf_printk("FILE no pipe_inode_info pointer");
	    return 0;
	}
	
	struct pipe_inode_info *pipe = *pipe_ptr;
	unsigned int head = BPF_CORE_READ(pipe, head);
	unsigned int tail = BPF_CORE_READ(pipe, tail);
	unsigned int ring_size = BPF_CORE_READ(pipe, ring_size);
	bpf_printk("FILE head: %u", head);
	bpf_printk("FILE tail: %u", tail);
	bpf_printk("FILE ring: %u", ring_size);
	unsigned int flags = BPF_CORE_READ(pipe, bufs, flags);
	bpf_printk("FILE flags: %u", flags);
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

## Performance
The performance was evaluated using 'perf stat -d', using a single script as the workload. The script can be found below. The workload will splice 1MB of data from the input file(generated by /dev/random) into a the write-part of a pipe. This call will trigger most of my program, except it will not have the PIPE_BUF_FLAG_CAN_MERGE flag set, as otherwise the program will block. The second call to splice will then read from the read-part of the pipe and splice into the outputfile. This part will exit faster in the file_permission hook, as fd_out(in terms of the splice call) is not a pipe, and therefore we return faster, and don't add an entry to the values map. Finally we perform an arbitrary read to include some other I/O operation that will trigger the file_permission hook, but which is not a splice syscall. 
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






