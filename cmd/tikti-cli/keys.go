package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"

	"github.com/spf13/cobra"
)

// keysCmd supports overlapping key rotation (docs/iam/01-signing-key-rotation.md).
func keysCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "keys", Short: "Signing key rotation helpers"}
	var bits int
	var kid string
	generate := &cobra.Command{
		Use:   "generate",
		Short: "Print a new RS256 PKCS#8 private key for iam.keyRotation",
		RunE: func(cmd *cobra.Command, args []string) error {
			return writeRSAKey(cmd.OutOrStdout(), cmd.ErrOrStderr(), bits, kid)
		},
	}
	generate.Flags().IntVar(&bits, "bits", 3072, "RSA modulus size (2048..4096)")
	generate.Flags().StringVar(&kid, "kid", "", "Key id to announce in the summary")
	secret := &cobra.Command{
		Use:   "secret",
		Short: "Print a new 32-byte random secret (HS256 jwtSecret or installation apiKey)",
		RunE: func(cmd *cobra.Command, args []string) error {
			buf := make([]byte, 32)
			if _, err := rand.Read(buf); err != nil {
				return err
			}
			_, err := fmt.Fprintln(cmd.OutOrStdout(), base64.RawURLEncoding.EncodeToString(buf))
			return err
		},
	}
	cmd.AddCommand(generate, secret)
	return cmd
}

func writeRSAKey(out, summary io.Writer, bits int, kid string) error {
	if bits < 2048 || bits > 4096 {
		return errors.New("bits must be between 2048 and 4096")
	}
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		return err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	if err := pem.Encode(out, &pem.Block{Type: "PRIVATE KEY", Bytes: der}); err != nil {
		return err
	}
	publicDER, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	fingerprint := sha256.Sum256(publicDER)
	_, err = fmt.Fprintf(summary, "generated RSA-%d key kid=%q sha256=%s\n", bits, kid, hex.EncodeToString(fingerprint[:8]))
	return err
}
