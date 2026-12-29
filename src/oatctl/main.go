package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"oatproxy.local/oatctl/internal/common"
	"oatproxy.local/oatctl/internal/firewall"
	"oatproxy.local/oatctl/internal/kernel"
	"oatproxy.local/oatctl/internal/setup"
	"oatproxy.local/oatctl/internal/supervisor"
	"oatproxy.local/oatctl/internal/web"
)

var Version = "dev"

func printUsage() {
	fmt.Printf(`oatctl %s — Unified %s control plane (kernel, web, supervisor, setup)

Usage:
  oatctl <command> [args]

Commands:
  kernel <args...>       Manage proxy kernels (alias: oatkernel)
  web <args...>          Control HTTPS dashboard & users (alias: oatweb)
  supervisor [args...]   Run Docker PID 1 supervisor (alias: oat-supervisor)
  init [options]         Generate missing proxy certs, configs, secrets & web admin
  install [options]      Install/update systemd units, permissions, kernels & symlinks
  firewall <action>      Inspect, plan or apply host/GCP/AWS ingress rules
  uninstall [--purge]    Remove systemd units & /usr/local/bin symlinks
  pack [--full] [out]    Create portable VPS migration archive (.tar.gz + .sha256)
  version                Print oatctl version

Symlink invocation:
  Invoking this binary via symlinks named 'oatkernel', 'oatweb', or
  'oat-supervisor' automatically dispatches to the matching subcommand.
`, Version, common.ProductName)
}

func main() {
	invoked := strings.ToLower(filepath.Base(os.Args[0]))
	args := os.Args[1:]

	switch invoked {
	case "oatkernel":
		os.Exit(kernel.RunCLI(args))
	case "oatweb":
		os.Exit(web.Run(args))
	case "oat-supervisor":
		os.Exit(supervisor.Run(args))
	}

	if len(args) == 0 {
		printUsage()
		os.Exit(0)
	}

	switch args[0] {
	case "kernel":
		os.Exit(kernel.RunCLI(args[1:]))
	case "web":
		os.Exit(web.Run(args[1:]))
	case "supervisor":
		os.Exit(supervisor.Run(args[1:]))
	case "init":
		os.Exit(setup.RunInitCLI(args[1:]))
	case "firewall":
		os.Exit(firewall.CLI(args[1:]))
	case "install":
		os.Exit(setup.RunInstallCLI(args[1:]))
	case "uninstall":
		os.Exit(setup.RunUninstallCLI(args[1:]))
	case "pack":
		os.Exit(setup.RunPackCLI(args[1:], Version))
	case "version", "-v", "--version":
		fmt.Printf("oatctl %s\n", Version)
		os.Exit(0)
	case "-h", "--help", "help":
		printUsage()
		os.Exit(0)
	default:
		fmt.Fprintf(os.Stderr, "Unknown command: %s\n\n", args[0])
		printUsage()
		os.Exit(2)
	}
}
