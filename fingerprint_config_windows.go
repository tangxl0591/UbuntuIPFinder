package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

type fingerprintConfig struct {
	Fingerprint string `json:"fingerprint"`
	KeyType     string `json:"key_type"`
}

func fingerprintConfigPath() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(exe), "FindUbuntu.json"), nil
}

func readFingerprintConfig() (fingerprintConfig, error) {
	var cfg fingerprintConfig
	path, err := fingerprintConfigPath()
	if err != nil {
		return cfg, err
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return cfg, nil
	}
	if err != nil {
		return cfg, err
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return cfg, fmt.Errorf("%s: %w", path, err)
	}
	if !validFingerprint(cfg.Fingerprint) || len(keyAlgorithms[cfg.KeyType]) == 0 {
		return cfg, fmt.Errorf("%s 中的指纹或密钥类型无效", path)
	}
	return cfg, nil
}

func writeFingerprintConfig(cfg fingerprintConfig) error {
	path, err := fingerprintConfigPath()
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".FindUbuntu-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	encoder := json.NewEncoder(tmp)
	encoder.SetIndent("", "  ")
	if err := errors.Join(encoder.Encode(cfg), tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
