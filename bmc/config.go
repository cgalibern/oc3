package bmc

import (
	"fmt"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

type (
	// Config is the configuration of oc3-bmc. The secrets are read from
	// files, never written in the configuration.
	Config struct {
		Collector   CollectorConfig `yaml:"collector"`
		Defaults    BMCConfig       `yaml:"defaults"`
		Concurrency int             `yaml:"concurrency"`
		Fields      map[string]Rule `yaml:"fields"`
		BMCs        []BMCConfig     `yaml:"bmcs"`
	}

	// CollectorConfig is how oc3-bmc reaches the collector: its url, and a
	// token file, or a user and a password file.
	CollectorConfig struct {
		URL          string        `yaml:"url"`
		User         string        `yaml:"user"`
		PasswordFile string        `yaml:"password_file"`
		TokenFile    string        `yaml:"token_file"`
		Insecure     bool          `yaml:"insecure"`
		CAFile       string        `yaml:"ca_file"`
		Timeout      time.Duration `yaml:"timeout"`
	}

	// BMCConfig is a BMC to read, its settings defaulting to those of
	// Defaults. Nodename names its node when its serial and its host name
	// do not find it.
	BMCConfig struct {
		Address      string        `yaml:"address"`
		Nodename     string        `yaml:"nodename"`
		User         string        `yaml:"user"`
		PasswordFile string        `yaml:"password_file"`
		Insecure     *bool         `yaml:"insecure"`
		CAFile       string        `yaml:"ca_file"`
		Timeout      time.Duration `yaml:"timeout"`
	}
)

// LoadConfig reads the configuration file.
func LoadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg Config
	if err := yaml.Unmarshal(b, &cfg); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if cfg.Collector.URL == "" {
		return nil, fmt.Errorf("%s: collector.url is required", path)
	}
	if cfg.Concurrency <= 0 {
		cfg.Concurrency = 4
	}
	if cfg.Collector.Timeout <= 0 {
		cfg.Collector.Timeout = 30 * time.Second
	}
	if _, err := Rules(cfg.Fields); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	for i, b := range cfg.BMCs {
		if b.Address == "" {
			return nil, fmt.Errorf("%s: bmcs[%d]: address is required", path, i)
		}
	}
	return &cfg, nil
}

// secret returns the first line of the file, "" for no file.
func secret(path string) (string, error) {
	if path == "" {
		return "", nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	s, _, _ := strings.Cut(string(b), "\n")
	return strings.TrimSpace(s), nil
}

// resolved returns the settings of the BMC completed by the defaults.
func (cfg *Config) resolved(b BMCConfig) BMCConfig {
	d := cfg.Defaults
	if b.User == "" {
		b.User = d.User
	}
	if b.PasswordFile == "" {
		b.PasswordFile = d.PasswordFile
	}
	if b.Insecure == nil {
		b.Insecure = d.Insecure
	}
	if b.CAFile == "" {
		b.CAFile = d.CAFile
	}
	if b.Timeout <= 0 {
		b.Timeout = d.Timeout
	}
	if b.Timeout <= 0 {
		b.Timeout = 30 * time.Second
	}
	return b
}
