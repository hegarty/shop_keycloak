// Command kc-launch resolves secret-backed environment variables from AWS
// Secrets Manager and then exec()s the given command (see internal/launch).
//
//	kc-launch -- /opt/keycloak/bin/kc.sh start --optimized
//
// Mappings come from $KC_LAUNCH_SECRETS. With no mappings it execs the
// command unchanged, so the image also runs locally without AWS.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	smtypes "github.com/aws/aws-sdk-go-v2/service/secretsmanager/types"

	"github.com/hegarty/shop_keycloak/internal/launch"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "kc-launch:", err)
		os.Exit(1)
	}
}

func run() error {
	args := os.Args[1:]
	if len(args) > 0 && args[0] == "--" {
		args = args[1:]
	}
	if len(args) == 0 {
		return errors.New("usage: kc-launch -- <command> [args...]")
	}
	maps, err := launch.ParseMappings(os.Getenv("KC_LAUNCH_SECRETS"))
	if err != nil {
		return err
	}
	env := os.Environ()
	if len(maps) > 0 {
		timeout := 60 * time.Second
		if v := os.Getenv("KC_LAUNCH_TIMEOUT"); v != "" {
			if timeout, err = time.ParseDuration(v); err != nil {
				return fmt.Errorf("KC_LAUNCH_TIMEOUT: %w", err)
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		cfg, err := awsconfig.LoadDefaultConfig(ctx)
		if err != nil {
			return fmt.Errorf("aws config: %w", err)
		}
		values, err := launch.Resolve(ctx, smSource{secretsmanager.NewFromConfig(cfg)}, maps)
		if err != nil {
			return err
		}
		names := make([]string, 0, len(values))
		for k := range values {
			names = append(names, k)
		}
		// Names only, never values.
		fmt.Fprintf(os.Stderr, "kc-launch: resolved %d secret-backed variables: %s\n", len(values), strings.Join(names, ","))
		env = launch.MergeEnv(env, values)
	}
	env = launch.MergeEnv(env, map[string]string{"KC_LAUNCH_SECRETS": ""})
	path, err := exec.LookPath(args[0])
	if err != nil {
		return err
	}
	return syscall.Exec(path, args, env) //nolint:gosec // the command is the container's own entrypoint, fixed in the image
}

type smSource struct{ c *secretsmanager.Client }

func (s smSource) SecretString(ctx context.Context, id string) (string, bool, error) {
	out, err := s.c.GetSecretValue(ctx, &secretsmanager.GetSecretValueInput{SecretId: aws.String(id)})
	if err != nil {
		var nf *smtypes.ResourceNotFoundException
		if errors.As(err, &nf) {
			// A Terraform-created shell with no version yet reports
			// ResourceNotFound for GetSecretValue: treat as "no value".
			return "", false, nil
		}
		if strings.Contains(err.Error(), "AccessDenied") {
			return "", false, launch.PermanentError{Err: err}
		}
		return "", false, err
	}
	if out.SecretString == nil {
		return "", false, nil
	}
	return *out.SecretString, true, nil
}
