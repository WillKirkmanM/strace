use nix::sys::ptrace;
use nix::sys::wait::{waitpid, WaitStatus};
use nix::unistd::{execvp, fork, ForkResult, Pid};
use std::env;
use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 1. Parse arguments (e.g., "cargo run -- ls -la")
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!("Usage: {} <command> [args...]", args[0]);
        std::process::exit(1);
    }

    let cmd = CString::new(args[1].clone())?;
    let cmd_args: Vec<CString> = args[1..]
        .iter()
        .map(|arg| CString::new(arg.clone()).unwrap())
        .collect();

    // 2. Fork the process
    match unsafe { fork() } {
        Ok(ForkResult::Child) => {
            // --- CHILD PROCESS ---
            
            // Allow the parent to trace this process
            ptrace::traceme().unwrap();
            
            // Replace the child process with the user's command
            // This will trigger a SIGTRAP, stopping the child and notifying the parent
            execvp(&cmd, &cmd_args).unwrap();
            
            // Should never reach here
            std::process::exit(1);
        }
        Ok(ForkResult::Parent { child }) => {
            // --- PARENT PROCESS ---
            run_tracer(child)?;
        }
        Err(err) => {
            panic!("Fork failed: {}", err);
        }
    }

    Ok(())
}

fn run_tracer(child: Pid) -> Result<(), Box<dyn std::error::Error>> {
    // Wait for the child to stop after execvp (the first SIGTRAP)
    waitpid(child, None)?;

    let mut syscall_entry = true;

    loop {
        // Continue execution but stop at the next syscall entry or exit
        ptrace::syscall(child, None)?;

        // Wait for the child to change state (stop at syscall or exit)
        let status = waitpid(child, None)?;

        match status {
            WaitStatus::Exited(pid, code) => {
                println!("\nProcess {} exited with code {}", pid, code);
                break;
            }
            WaitStatus::Stopped(pid, signal) => {
                // If stopped by SIGTRAP, it's likely a syscall hit
                if signal == nix::sys::signal::Signal::SIGTRAP {
                   // Or it could be a special ptrace event, 
                   // but for a basic tracer, we assume it's the syscall stop.
                   handle_syscall(pid, &mut syscall_entry)?;
                } else {
                    println!("Process stopped by signal: {:?}", signal);
                }
            }
            _ => {
                // Handle other statuses (Signaled, Continued, etc.)
                break;
            }
        }
    }
    Ok(())
}

fn handle_syscall(child: Pid, entry: &mut bool) -> Result<(), Box<dyn std::error::Error>> {
    // Get CPU registers to read syscall arguments
    let regs = ptrace::getregs(child)?;

    // On x86_64:
    // orig_rax = syscall number
    // rdi, rsi, rdx, r10, r8, r9 = arguments
    // rax = return value (only valid on exit)

    if *entry {
        // --- SYSCALL ENTRY ---
        // Just printing the ID. In a real strace, you map this ID to a name (e.g., 1 -> write).
        print!("syscall_{}({}, {}, {}, ...) ", regs.orig_rax, regs.rdi, regs.rsi, regs.rdx);
        *entry = false;
    } else {
        // --- SYSCALL EXIT ---
        println!("= {}", regs.rax);
        *entry = true;
    }

    Ok(())
}