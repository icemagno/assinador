package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

type Config struct {
	Server ServerConfig `yaml:"server"`
	Token  TokenConfig  `yaml:"token"`
}

// TokenConfig ajusta a detecção de token USB (PKCS#11).
type TokenConfig struct {
	// Libraries: bibliotecas PKCS#11 extras (caminho completo da .dll/.so), testadas antes
	// das conhecidas pelo agente. Útil para token de outro fabricante.
	Libraries []string `yaml:"libraries"`
}

type ServerConfig struct {
	Scheme string `yaml:"scheme"`
	Host   string `yaml:"host"`
	Port   int    `yaml:"port"`
	URL    string `yaml:"url"`
}

func Default() Config {
	return Config{
		Server: ServerConfig{
			Scheme: "http",
			Host:   "127.0.0.1",
			Port:   8080,
		},
	}
}

// BaseURL retorna a URL base normalizada do servidor backend (sem barra final).
func (s ServerConfig) BaseURL() string {
	if strings.TrimSpace(s.URL) != "" {
		return strings.TrimRight(strings.TrimSpace(s.URL), "/")
	}
	scheme := strings.TrimSpace(s.Scheme)
	if scheme == "" {
		scheme = "http"
	}
	host := strings.TrimSpace(s.Host)
	if host == "" {
		host = "127.0.0.1"
	}
	port := s.Port
	if port <= 0 {
		port = 8080
	}
	return fmt.Sprintf("%s://%s:%d", scheme, host, port)
}

// Load carrega config.yaml do caminho explícito (se informado) ou procura automaticamente
// no diretório atual e ao lado do executável. Retorna também o caminho carregado (ou "" se padrão).
func Load(explicitPath string) (Config, string, error) {
	cfg := Default()

	candidates := make([]string, 0, 3)
	if explicitPath != "" {
		candidates = append(candidates, explicitPath)
	} else {
		candidates = append(candidates, "config.yaml")
		if exe, err := os.Executable(); err == nil {
			exeDir := filepath.Dir(exe)
			candidates = append(candidates, filepath.Join(exeDir, "config.yaml"))
			// Também verifica o diretório pai (ex.: rodando de agent/bin/assinador-agent.exe).
			candidates = append(candidates, filepath.Join(filepath.Dir(exeDir), "config.yaml"))
		}
	}

	var chosen string
	for _, p := range candidates {
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			chosen = p
			break
		}
	}

	if chosen == "" {
		if explicitPath != "" {
			return cfg, "", fmt.Errorf("arquivo de configuração não encontrado: %s", explicitPath)
		}
		return cfg, "", nil
	}

	raw, err := os.ReadFile(chosen)
	if err != nil {
		return cfg, "", fmt.Errorf("falha ao ler %s: %w", chosen, err)
	}
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		return cfg, "", fmt.Errorf("erro de sintaxe YAML em %s: %w", chosen, err)
	}

	if cfg.Server.Scheme == "" {
		cfg.Server.Scheme = "http"
	}
	if cfg.Server.Host == "" {
		cfg.Server.Host = "127.0.0.1"
	}
	if cfg.Server.Port <= 0 {
		cfg.Server.Port = 8080
	}
	return cfg, chosen, nil
}
