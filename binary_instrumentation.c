#define _GNU_SOURCE
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <sys/user.h>
#include <sys/types.h>
#include <sys/syscall.h>
#include <sys/reg.h>
#include <stdint.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>

#define MAX_BLOCKS 65536            // threshold for number of instructions that can be executed
#define MAX_SYSCALLS 5000           // threshold for detection infinite looping
#define MAX_INSTRUCTIONS 100000    //threshold for detecting infinite looping
#define MAX_INPUT_SIZE 10000
// defines for ptrace WIF (exit, signaled, stop)
#define CLEAN_EXIT -2
#define UNHANDLED_SIGNAL -3

static uintptr_t blocks[MAX_BLOCKS];
static int syscalls[MAX_BLOCKS];
static int block_count = 0;
static int unique_addrs = 0;

/* ---------------------------------------------------------
   Add a block start if not already in our list
   --------------------------------------------------------- */
int add_rip(uintptr_t addr, long syscall) {
    for (int i = 0; i < block_count; i++) {
        if (blocks[i] == addr) {
            if (syscalls[i] == syscall) {
                return i;
            } else {
                unique_addrs -=1;
            }
        }
    }

    if (block_count >= MAX_BLOCKS)
        return -1;
    unique_addrs +=1;
    blocks[block_count] = addr;
    syscalls[block_count] = syscall;
    return block_count++;
}


/* ---------------------------------------------------------
   MAIN TRACER
   --------------------------------------------------------- */
int main(int argc, char **argv) {

    char fuzz_input[MAX_INPUT_SIZE];
    if (fgets(fuzz_input, MAX_INPUT_SIZE, stdin)) {
        //successful
    } else {
        return 1;
    }
    int start = 0;
    long ins;
    // Value init for important stdout values
    int syscall_count = 0;
    int ins_count = 0;

    
    
    int stop_status = -1;
    int status;
    long syscall = 0;
    pid_t pid = fork();  // Create a child process
    struct user_regs_struct regs;
    
    if (pid == 0) {
        // CHILD PROCESS: Run the target binary
        // Create a pipe
        int pipe_fd[2];
        if (pipe(pipe_fd) == -1) {
            perror("pipe failed");
            return 1;
        }

        // Write data to the pipe
        write(pipe_fd[1], fuzz_input, strlen(fuzz_input));

        // Redirect stdin to the pipe
        if (dup2(pipe_fd[0], STDIN_FILENO) == -1) {
            perror("dup2 failed");
            return 1;
        }

        // Close the write end of the pipe as it's no longer needed
        close(pipe_fd[1]);



        // Start tracing the child process
        ptrace(PTRACE_TRACEME, 0, 0, 0);
        // Execute the target binary (argv[1] is the binary path)
        printf("ARGV1 %s\n", argv[1]);
        execl(argv[1], argv[1], NULL);
        perror("execl");
        exit(1);
    } else {
        // parent processing, entirely "parent control" - now overlooking the child process

        // pre-check, ensure the binary actual runs lol.
        waitpid(pid, &status, 0);
        if (!WIFSTOPPED(status)) {
            printf("CHILD DID NOT STOP AS EXECV\n");
            exit(1);
        }

        // I NEED TO DO CODE TRACKING / COVERAGE AND STDOUT

        // while loop for execution, used to step through each SYSCALL or SINGLESTEP (instruction based)
        // essentially, this tracks execution in the target binary
        while(1) {
            ptrace(PTRACE_GETREGS, pid, 0, &regs);
            //print_syscall(&regs);            
            if (WIFEXITED(status)) {
                stop_status = WEXITSTATUS(status);
                break;
            } else if (WIFSIGNALED(status)) {
                stop_status = UNHANDLED_SIGNAL;
                break;
            } else if (WIFSTOPPED(status)) {
                stop_status = WSTOPSIG(status);
                // SIGTRAP, or status 5, is a breakpoint signal, part of ptrace
                // and is ignored so the program continues running.
                if (stop_status != SIGTRAP) {
                    break;
                }
            }

            if (start == 1) {
                ins = ptrace(PTRACE_PEEKTEXT, pid, regs.rip, NULL);
                //printf("RIP: 0x%llx Instruction Executed: 0x%lx\n", regs.rip, ins);
            }

            // detecting a SYS write (value of 1), will then SINGLESTEP
            // otherwise, traces SYSCALLs
            long syscall = regs.orig_rax;
            if (syscall == SYS_write) {
                start = 1;
                ins_count += 1;
                ptrace(PTRACE_SINGLESTEP, pid, NULL, NULL);
                ins = ptrace(PTRACE_PEEKTEXT, pid, regs.rip, NULL);      
                add_rip(regs.rip, regs.orig_rax);

            } else {
                syscall_count += 1;
                ptrace(PTRACE_SYSCALL, pid, NULL, NULL);
                ins = ptrace(PTRACE_PEEKTEXT, pid, regs.rip, NULL);
                add_rip(regs.rip, regs.orig_rax);

            }

            // kill switch for detecting infinite loops or hangs
            if (ins_count >= MAX_INSTRUCTIONS || syscall_count >= MAX_SYSCALLS) {
                stop_status = SIGXCPU;
                break;
            }
            waitpid(pid, &status, 0);
        }
        int cap_stat = WEXITSTATUS(status);
        // KILL THE CHILD - no matter what, we've finished processing. Child should be killed.
        ptrace(PTRACE_KILL, pid, NULL, NULL);
        printf("Process Statistics Start\n");
        printf("SYSCALL Count : %d\n", syscall_count);
        printf("Instruction Count : %d\n", ins_count);
        printf("Stop Status : %d\n", stop_status);
        printf("Process Status : %d\n", cap_stat);
        printf("Unique Address Count : %d\n", unique_addrs);
        printf("RIP addresses and syscalls\n");
        for (int i = 0; i < block_count; i++) {
            printf("0x%lx | %d\n", blocks[i], syscalls[i]);
        }
        printf("Process Statistics End\n");
        return 0;
    }
    return 0;
}