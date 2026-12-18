package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	"github.com/xtls/xray-core/common/cmdarg"
	"github.com/xtls/xray-core/common/errors"
	clog "github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/platform"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/main/commands/base"
	"google.golang.org/protobuf/proto"
)

var cmdRun = &base.Command{
	UsageLine: "{{.Exec}} run [-c config.json] [-confdir dir]",
	Short:     "Run Xray with config, the default command",
	Long: `
Run Xray with config, the default command.

The -config=file, -c=file flags set the config files for
Xray. Multiple assign is accepted.

The -confdir=dir flag sets a dir with multiple json config

The -format=json flag sets the format of config files.
Default "auto".

The -test flag tells Xray to test config files only,
without launching the server.

The -dump flag tells Xray to print the merged config.
	`,
}

// The --lua-privileged-pubkey=key flag sets the trusted Ed25519 public key
// for privileged local Lua scripts, encoded as unpadded Base64URL.

func init() {
	cmdRun.Run = executeRun // break init loop
	log.SetFlags(log.Ldate | log.Ltime | log.Lmicroseconds)
}

var (
	configFiles cmdarg.Arg // "Config file for Xray.", the option is customed type, parse in main
	configDir   string
	dump        = cmdRun.Flag.Bool("dump", false, "Dump merged config only, without launching Xray server.")
	test        = cmdRun.Flag.Bool("test", false, "Test config file only, without launching Xray server.")
	format      = cmdRun.Flag.String("format", "auto", "Format of input file.")
	// TODO: Restore this flag and its help text when Lua privileged signature authorization is re-enabled.
	// luaPrivilegedPublicKey = cmdRun.Flag.String("lua-privileged-pubkey", "", "Unpadded Base64URL Ed25519 public key for privileged local Lua scripts.")

	/* We have to do this here because Golang's Test will also need to parse flag, before
	 * main func in this file is run.
	 */
	_ = func() bool {
		cmdRun.Flag.Var(&configFiles, "config", "Config path for Xray.")
		cmdRun.Flag.Var(&configFiles, "c", "Short alias of -config")
		cmdRun.Flag.StringVar(&configDir, "confdir", "", "A dir with multiple json config")

		return true
	}()
)

func executeRun(cmd *base.Command, args []string) {
	if *dump {
		clog.ReplaceWithSeverityLogger(clog.Severity_Warning)
		errCode := dumpConfig()
		os.Exit(errCode)
	}

	printVersion()
	activeConfig, err := loadXrayConfig()
	if err != nil {
		fmt.Println("Failed to start:", err)
		// Configuration error. Exit with a special value to prevent systemd from restarting.
		os.Exit(23)
	}
	activeConfig = cloneXrayConfig(activeConfig)

	server, err := newXrayServer(cloneXrayConfig(activeConfig))
	if err != nil {
		fmt.Println("Failed to start:", err)
		// Configuration error. Exit with a special value to prevent systemd from restarting.
		os.Exit(23)
	}

	if *test {
		_ = server.Close()
		fmt.Println("Configuration OK.")
		os.Exit(0)
	}

	if err := server.Start(); err != nil {
		fmt.Println("Failed to start:", err)
		os.Exit(-1)
	}

	// Explicitly triggering GC to remove garbage from config loading.
	runtime.GC()
	debug.FreeOSMemory()

	osSignals := make(chan os.Signal, 4)
	signal.Notify(osSignals, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)

	for {
		sig := <-osSignals

		switch sig {
		case syscall.SIGHUP:
			errors.LogInfo(context.Background(), "received SIGHUP, reloading configuration...")
			newConfig, err := loadXrayConfig()
			if err != nil {
				errors.LogWarning(context.Background(), "failed to reload config: ", err, "; keeping current server")
				continue
			}

			oldServer := server
			if err, timedOut := closeServerWithTimeout(oldServer, serverCloseTimeout); timedOut {
				errors.LogWarning(context.Background(), "stopping current server timed out after ", serverCloseTimeout, "; continuing reload with recovery")
			} else if err != nil {
				errors.LogWarning(context.Background(), "failed to stop current server cleanly: ", err, "; continuing reload with recovery")
			}

			newServer, err := newXrayServer(cloneXrayConfig(newConfig))
			if err == nil {
				err = newServer.Start()
			}

			if err != nil {
				errors.LogWarning(context.Background(), "failed to start new server: ", err, "; rolling back to previous config")
				if newServer != nil {
					if closeErr, timedOut := closeServerWithTimeout(newServer, serverCloseTimeout); timedOut {
						errors.LogWarning(context.Background(), "closing failed new server timed out after ", serverCloseTimeout)
					} else if closeErr != nil {
						errors.LogWarning(context.Background(), "failed to close failed new server: ", closeErr)
					}
				}

				rollbackServer, rollbackErr := startRollbackServer(func() (core.Server, error) {
					return newXrayServer(cloneXrayConfig(activeConfig))
				}, 5, 200*time.Millisecond)
				if rollbackErr != nil {
					errors.LogError(context.Background(), "rollback failed to restore previous server: ", rollbackErr, "; exiting")
					os.Exit(1)
				}
				server = rollbackServer
				errors.LogWarning(context.Background(), "rollback succeeded; previous configuration restored")
				continue
			}

			server = newServer
			activeConfig = cloneXrayConfig(newConfig)
			runtime.GC()
			errors.LogInfo(context.Background(), "configuration reloaded successfully")
			continue
		}

		// SIGINT or SIGTERM — shut down
		errors.LogInfo(context.Background(), "received signal ", sig, ", shutting down...")

		// Grace period: allow in-flight connections to finish
		done := make(chan struct{})
		go func() {
			server.Close()
			close(done)
		}()

		waitForShutdown(done, osSignals, serverCloseTimeout)
		break
	}
}

func dumpConfig() int {
	files, err := getConfigFilePath(false)
	if err != nil {
		fmt.Println(err)
		return 23
	}
	if config, err := core.GetMergedConfig(files); err != nil {
		fmt.Println(err)
		time.Sleep(1 * time.Second)
		return 23
	} else {
		fmt.Print(config)
	}
	return 0
}

func fileExists(file string) bool {
	info, err := os.Stat(file)
	return err == nil && !info.IsDir()
}

func dirExists(file string) bool {
	if file == "" {
		return false
	}
	info, err := os.Stat(file)
	return err == nil && info.IsDir()
}

func getRegepxByFormat() string {
	switch strings.ToLower(*format) {
	case "json":
		return `^.+\.(json|jsonc)$`
	case "toml":
		return `^.+\.toml$`
	case "yaml", "yml":
		return `^.+\.(yaml|yml)$`
	default:
		return `^.+\.(json|jsonc|toml|yaml|yml)$`
	}
}

func readConfDir(dirPath string) (cmdarg.Arg, error) {
	confs, err := os.ReadDir(dirPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read confdir %q: %w", dirPath, err)
	}
	confFiles := make(cmdarg.Arg, 0, len(confs))
	for _, f := range confs {
		matched, err := regexp.MatchString(getRegepxByFormat(), f.Name())
		if err != nil {
			return nil, fmt.Errorf("failed to match config file pattern for %q: %w", f.Name(), err)
		}
		if matched {
			confFiles = append(confFiles, path.Join(dirPath, f.Name()))
		}
	}
	return confFiles, nil
}

func getConfigFilePath(verbose bool) (cmdarg.Arg, error) {
	files := append(cmdarg.Arg(nil), configFiles...)

	if dirExists(configDir) {
		if verbose {
			log.Println("Using confdir from arg:", configDir)
		}
		confFiles, err := readConfDir(configDir)
		if err != nil {
			return nil, err
		}
		files = append(files, confFiles...)
	} else if envConfDir := platform.GetConfDirPath(); dirExists(envConfDir) {
		if verbose {
			log.Println("Using confdir from env:", envConfDir)
		}
		confFiles, err := readConfDir(envConfDir)
		if err != nil {
			return nil, err
		}
		files = append(files, confFiles...)
	}

	if len(files) > 0 {
		return files, nil
	}

	if workingDir, err := os.Getwd(); err == nil {
		suffixes := []string{".json", ".jsonc", ".toml", ".yaml", ".yml"}
		for _, suffix := range suffixes {
			configFile := filepath.Join(workingDir, "config"+suffix)
			if fileExists(configFile) {
				if verbose {
					log.Println("Using default config: ", configFile)
				}
				return cmdarg.Arg{configFile}, nil
			}
		}
	}

	if configFile := platform.GetConfigurationPath(); fileExists(configFile) {
		if verbose {
			log.Println("Using config from env: ", configFile)
		}
		return cmdarg.Arg{configFile}, nil
	}

	if verbose {
		log.Println("Using config from STDIN")
	}
	return cmdarg.Arg{"stdin:"}, nil
}

func getConfigFormat() string {
	f := core.GetFormatByExtension(*format)
	if f == "" {
		f = "auto"
	}
	return f
}

func loadXrayConfig() (*core.Config, error) {
	// TODO: Restore public key initialization when Lua privileged signature authorization is re-enabled.
	// if err := lua.SetPrivilegedPublicKey(*luaPrivilegedPublicKey); err != nil {
	// 	return nil, errors.New("failed to configure Lua privileged authorization").Base(err)
	// }

	configFiles, err := getConfigFilePath(true)
	if err != nil {
		return nil, errors.New("failed to resolve config file path").Base(err)
	}

	c, err := core.LoadConfig(getConfigFormat(), configFiles)
	if err != nil {
		return nil, errors.New("failed to load config files: [", configFiles.String(), "]").Base(err)
	}
	return c, nil
}

func cloneXrayConfig(c *core.Config) *core.Config {
	if c == nil {
		return nil
	}
	cloned, ok := proto.Clone(c).(*core.Config)
	if !ok {
		return nil
	}
	return cloned
}

const serverCloseTimeout = 15 * time.Second

func closeServerWithTimeout(s core.Server, timeout time.Duration) (error, bool) {
	errCh := make(chan error, 1)
	go func() {
		errCh <- s.Close()
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case err := <-errCh:
		return err, false
	case <-timer.C:
		return nil, true
	}
}

func waitForShutdown(done <-chan struct{}, osSignals <-chan os.Signal, timeout time.Duration) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		select {
		case <-done:
			errors.LogInfo(context.Background(), "shutdown complete")
			return
		case <-timer.C:
			errors.LogWarning(context.Background(), "shutdown timed out after ", timeout, ", forcing exit")
			return
		case sig := <-osSignals:
			if sig == syscall.SIGHUP {
				errors.LogInfo(context.Background(), "ignoring SIGHUP during shutdown")
				continue
			}
			errors.LogWarning(context.Background(), "received second signal ", sig, ", forcing exit")
			return
		}
	}
}

func newXrayServer(c *core.Config) (core.Server, error) {
	server, err := core.New(c)
	if err != nil {
		return nil, errors.New("failed to create server").Base(err)
	}

	return server, nil
}

func startRollbackServer(build func() (core.Server, error), attempts int, backoff time.Duration) (core.Server, error) {
	if attempts < 1 {
		attempts = 1
	}
	var lastErr error
	for i := range attempts {
		srv, err := build()
		if err != nil {
			lastErr = err
		} else if startErr := srv.Start(); startErr == nil {
			return srv, nil
		} else {
			lastErr = startErr
			if closeErr, timedOut := closeServerWithTimeout(srv, serverCloseTimeout); timedOut {
				errors.LogWarning(context.Background(), "closing failed rollback server timed out after ", serverCloseTimeout)
			} else if closeErr != nil {
				errors.LogWarning(context.Background(), "failed to close failed rollback server: ", closeErr)
			}
		}
		if i+1 < attempts && backoff > 0 {
			time.Sleep(backoff)
		}
	}
	return nil, lastErr
}
