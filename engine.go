package main

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
	"time"

	"github.com/creack/pty"
	"golang.org/x/term"
)

// runEngine runs the engine with the environment and masks the secret values
// in its output. On a terminal it runs the engine in a pseudo-terminal, so its
// colours and prompts keep working; otherwise through pipes.
func (a *App) runEngine(engine string, args, env, secrets []string) (int, error) {
	// prepare command
	cmd := exec.Command(engine, args...)
	cmd.Env = env

	// run in a pseudo-terminal if attached to one
	stdout, _ := a.Stdout.(*os.File)
	if a.Stdin != nil && stdout != nil && term.IsTerminal(int(a.Stdin.Fd())) && term.IsTerminal(int(stdout.Fd())) {
		return a.runTerminal(cmd, secrets)
	}

	return a.runPipes(cmd, secrets)
}

func (a *App) runPipes(cmd *exec.Cmd, secrets []string) (int, error) {
	// connect
	outMask := NewMasker(a.Stdout, secrets)
	errMask := NewMasker(a.Stderr, secrets)
	if a.Stdin != nil {
		cmd.Stdin = a.Stdin
	}
	cmd.Stdout = outMask
	cmd.Stderr = errMask

	// handle signals: an interrupt from the terminal reaches the engine
	// itself, as it shares optf's process group, and is not passed on, as
	// Terraform stops at once on a second one
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	defer func() {
		signal.Stop(signals)
		close(signals)
	}()

	// start
	err := cmd.Start()
	if err != nil {
		return 1, err
	}

	// pass on termination
	go func() {
		for sig := range signals {
			if sig == syscall.SIGTERM {
				_ = cmd.Process.Signal(sig)
			}
		}
	}()

	// wait
	err = cmd.Wait()
	_ = outMask.Flush()
	_ = errMask.Flush()

	return exitCode(err)
}

func (a *App) runTerminal(cmd *exec.Cmd, secrets []string) (int, error) {
	// start in a pseudo-terminal
	ptmx, err := pty.Start(cmd)
	if err != nil {
		return 1, err
	}
	defer ptmx.Close()

	// follow the terminal's size
	_ = pty.InheritSize(a.Stdin, ptmx)
	winch := make(chan os.Signal, 1)
	signal.Notify(winch, syscall.SIGWINCH)
	defer func() {
		signal.Stop(winch)
		close(winch)
	}()
	go func() {
		for range winch {
			_ = pty.InheritSize(a.Stdin, ptmx)
		}
	}()

	// pass keys through as they are: Ctrl-C reaches the engine through the
	// pseudo-terminal, which turns it into an interrupt
	state, err := term.MakeRaw(int(a.Stdin.Fd()))
	if err != nil {
		_ = cmd.Process.Kill()
		return 1, err
	}
	a.raw.Store(true)
	defer func() {
		_ = term.Restore(int(a.Stdin.Fd()), state)
		a.raw.Store(false)
	}()

	// pass on signals sent to optf itself
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer func() {
		signal.Stop(signals)
		close(signals)
	}()
	go func() {
		for sig := range signals {
			_ = cmd.Process.Signal(sig)
		}
	}()

	// copy input and output
	go func() {
		_, _ = io.Copy(ptmx, a.Stdin)
	}()
	masker := NewMasker(a.Stdout, secrets)
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(masker, ptmx)
		close(done)
	}()

	// wait for the engine, then for its last output
	err = cmd.Wait()
	select {
	case <-done:
	case <-time.After(time.Second):
	}
	_ = masker.Flush()

	return exitCode(err)
}

// runPlain runs the engine as it is, for the commands that need neither the
// state nor the variables.
func (a *App) runPlain(engine string, args []string) (int, error) {
	// prepare command
	cmd := exec.Command(engine, args...)
	cmd.Env = environment(os.Environ(), nil, nil)
	if a.Stdin != nil {
		cmd.Stdin = a.Stdin
	}
	cmd.Stdout = a.Stdout
	cmd.Stderr = a.Stderr

	// leave interrupts to the engine, which gets them from the terminal
	signal.Ignore(os.Interrupt)
	defer signal.Reset(os.Interrupt)

	return exitCode(cmd.Run())
}

func exitCode(err error) (int, error) {
	// handle success
	if err == nil {
		return 0, nil
	}

	// handle exit
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		code := exit.ExitCode()
		if code < 0 {
			code = 1
		}
		return code, nil
	}

	return 1, err
}
