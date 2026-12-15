package cli

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/urfave/cli/v3"
	"github.com/ysmood/whisper/internal/fileutil"
	whisper "github.com/ysmood/whisper/lib"
)

const (
	categoryFiles = "Files"

	fileExt = ".wsp"

	// stdio is the name of the stdin and the stdout.
	stdio = "-"
)

func keyFlag() cli.Flag {
	return &cli.StringFlag{
		Name: "key", Aliases: []string{"k"}, TakesFile: true, Sources: cli.EnvVars(envKeyPath),
		Usage: "`PATH` of your private key. By default the agent and ~/.ssh are searched for the right one",
	}
}

func outputFlag(usage string) cli.Flag {
	return &cli.StringFlag{Name: "output", Aliases: []string{"o"}, TakesFile: true, Usage: usage}
}

func forceFlag(usage string) cli.Flag {
	return &cli.BoolFlag{Name: "force", Aliases: []string{"f"}, Usage: usage}
}

func jsonFlag() cli.Flag {
	return &cli.BoolFlag{Name: "json", Usage: "Print JSON"}
}

func (a *App) encryptCommand() *cli.Command {
	return &cli.Command{
		Name:      "encrypt",
		Category:  categoryFiles,
		Usage:     "Encrypt a file or stdin",
		ArgsUsage: "[file]",
		Description: "The file can be a path or an https URL. The output is <file>" + fileExt + " ,\n" +
			"or stdout if the input is stdin or a URL.",
		Flags: []cli.Flag{
			&cli.StringSliceFlag{
				Name: "to", Aliases: []string{"t"}, Required: true,
				Usage: "`KEY` that can decrypt it, such as @jack or a path. Repeat it for more people",
			},
			&cli.StringFlag{
				Name: "sign", Aliases: []string{"s"},
				Usage: "Sign it with the private key of this `KEY`, such as @your-id",
			},
			keyFlag(),
			outputFlag("Write to the `FILE`, - means stdout"),
			forceFlag("Overwrite the output file"),
			&cli.BoolFlag{Name: "no-compress", Usage: "Don't compress the data"},
			&cli.BoolFlag{Name: "base64", Aliases: []string{"b"}, Usage: "Encode the output as base64"},
		},
		Action: a.encrypt,
	}
}

func (a *App) encrypt(ctx context.Context, cmd *cli.Command) error {
	path, err := optionalArg(cmd)
	if err != nil {
		return err
	}

	output := cmd.String("output")
	if output == "" {
		output = stdio
		if !isStdin(path) && !isURL(path) {
			output = expandHome(path) + fileExt
		}
	}

	if output == stdio && a.StdoutIsTerminal && !cmd.Bool("base64") {
		return &usageError{"refuse to print binary data to the terminal", "Use --output FILE, or --base64."}
	}

	opts := whisper.EncryptOptions{NoCompress: cmd.Bool("no-compress")}

	opts.To, err = a.findKeys(ctx, cmd.StringSlice("to"))
	if err != nil {
		return err
	}

	opts.Signer, opts.SignerLabel, err = a.findSigner(ctx, cmd.String("sign"), a.newIdentityFinder(cmd.String("key")))
	if err != nil {
		return err
	}

	input, err := a.openInput(ctx, path)
	if err != nil {
		return err
	}
	defer func() { _ = input.Close() }()

	return a.writeOutput(output, 0o644, cmd.Bool("force"), func(dst io.Writer) error {
		if !cmd.Bool("base64") {
			return encryptTo(dst, input, opts)
		}

		encoder := base64.NewEncoder(base64.StdEncoding, dst)

		err := encryptTo(encoder, input, opts)
		if err != nil {
			return err
		}

		err = encoder.Close()
		if err != nil {
			return err
		}

		_, err = fmt.Fprintln(dst)

		return err
	})
}

func encryptTo(dst io.Writer, src io.Reader, opts whisper.EncryptOptions) error {
	w, err := whisper.Encrypt(dst, opts)
	if err != nil {
		return err
	}

	_, err = io.Copy(w, src)
	if err != nil {
		return err
	}

	return w.Close()
}

// findSigner returns nil if the key is empty.
func (a *App) findSigner(ctx context.Context, key string, finder *identityFinder) (whisper.Identity, string, error) {
	if key == "" {
		return nil, "", nil
	}

	keys, err := a.findKey(ctx, key)
	if err != nil {
		return nil, "", err
	}

	id, err := finder.find(func(k whisper.PublicKey) bool { return slices.ContainsFunc(keys, k.Equal) })
	if errors.Is(err, whisper.ErrNotRecipient) {
		return nil, "", &hintError{
			fmt.Errorf("can't sign as %s, you don't have the private key of it", key),
			"Use whisper key show to see its public keys, and whisper key list to see yours.",
		}
	}
	if err != nil {
		return nil, "", err
	}

	return id, keys[0].Label, nil
}

func (a *App) decryptCommand() *cli.Command {
	return &cli.Command{
		Name:      "decrypt",
		Category:  categoryFiles,
		Usage:     "Decrypt a file or stdin, and check who signed it",
		ArgsUsage: "[file]",
		Description: "The file can be a path or an https URL. The output is stdout by default.\n" +
			"Only data that is verified is printed, but if a large file is cut short, the error comes after the first part\n" +
			"of the data. So check the exit code, or use --output, which never leaves a partial file.",
		Flags: []cli.Flag{
			&cli.StringFlag{Name: "from", Usage: "Fail if it isn't signed by this `KEY`, such as @jack"},
			keyFlag(),
			outputFlag("Write to the `FILE`"),
			forceFlag("Overwrite the output file"),
		},
		Action: a.decrypt,
	}
}

func (a *App) decrypt(ctx context.Context, cmd *cli.Command) error {
	path, err := optionalArg(cmd)
	if err != nil {
		return err
	}

	opts := whisper.DecryptOptions{}

	if from := cmd.String("from"); from != "" {
		opts.From, err = a.findKey(ctx, from)
		if err != nil {
			return err
		}
	}

	header, payload, err := a.openEncrypted(ctx, path)
	if err != nil {
		return err
	}
	defer func() { _ = payload.Close() }()

	opts.Identity, err = a.newIdentityFinder(cmd.String("key")).find(header.IsRecipient)
	if err != nil {
		return err
	}

	r, err := header.Decrypt(payload, opts)
	if err != nil {
		return err
	}
	defer func() { _ = r.Close() }()

	if header.Signer != nil && len(opts.From) == 0 {
		a.info("Warning: the file is signed, but the signer isn't verified. It claims to be %s. Use --from to verify it.",
			describeKey(header.Signer.Label, header.Signer.ID))
	}

	output := cmd.String("output")
	if output == "" {
		output = stdio
	}

	return a.writeOutput(output, 0o600, cmd.Bool("force"), func(dst io.Writer) error {
		_, err := io.Copy(dst, r)
		return err
	})
}

func (a *App) inspectCommand() *cli.Command {
	return &cli.Command{
		Name:      "inspect",
		Category:  categoryFiles,
		Usage:     "Show the recipients and the claimed signer of a file, without a private key",
		ArgsUsage: "[file]",
		Description: "The information isn't verified. Anyone can create a file that claims to be signed by someone else.\n" +
			"Use whisper decrypt --from to verify the signer.",
		Flags:  []cli.Flag{jsonFlag()},
		Action: a.inspect,
	}
}

type inspectKey struct {
	Label string `json:"label"`
	Type  string `json:"type"`
	ID    string `json:"id"`
}

type inspectResult struct {
	Format     int          `json:"format"`
	Compressed bool         `json:"compressed"`
	Signer     *inspectKey  `json:"signer"`
	Recipients []inspectKey `json:"recipients"`
}

func (a *App) inspect(ctx context.Context, cmd *cli.Command) error {
	path, err := optionalArg(cmd)
	if err != nil {
		return err
	}

	header, payload, err := a.openEncrypted(ctx, path)
	if err != nil {
		return err
	}
	_ = payload.Close()

	if cmd.Bool("json") {
		res := inspectResult{Format: whisper.Format, Compressed: header.Compressed}

		if s := header.Signer; s != nil {
			res.Signer = &inspectKey{s.Label, s.Type.String(), s.ID.String()}
		}

		for _, r := range header.Recipients {
			res.Recipients = append(res.Recipients, inspectKey{r.Label, r.Type.String(), r.ID.String()})
		}

		return a.printJSON(res)
	}

	signed := "no"
	if s := header.Signer; s != nil {
		signed = fmt.Sprintf("claims to be %s (not verified)", describeKey(s.Label, s.ID))
	}

	compressed := "no"
	if header.Compressed {
		compressed = "yes"
	}

	rows := [][]string{{"format:", strconv.Itoa(whisper.Format)}, {"compressed:", compressed}, {"signed:", signed}}

	for i, r := range header.Recipients {
		name := ""
		if i == 0 {
			name = "recipients:"
		}

		rows = append(rows, []string{name, describeKey(r.Label, r.ID) + " " + r.Type.String()})
	}

	return a.printTable(rows)
}

func describeKey(label string, id whisper.KeyID) string {
	if label == "" {
		return id.String()
	}

	return label + " " + id.String()
}

func isStdin(path string) bool { return path == "" || path == stdio }

func isURL(path string) bool { return strings.Contains(path, "://") }

func (a *App) openInput(ctx context.Context, path string) (io.ReadCloser, error) {
	if isStdin(path) {
		return io.NopCloser(a.Stdin), nil
	}

	if !isURL(path) {
		f, err := os.Open(expandHome(path))
		if err != nil {
			return nil, fmt.Errorf("failed to open the input file: %w", err)
		}

		return f, nil
	}

	if !strings.HasPrefix(path, "https://") {
		return nil, &usageError{"the URL must start with https://", ""}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to download the input: %w", err)
	}

	// The timeout is only for small requests.
	client := *a.HTTPClient
	client.Timeout = 0

	res, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to download the input: %w", err)
	}

	if res.StatusCode != http.StatusOK {
		_ = res.Body.Close()
		return nil, fmt.Errorf("failed to download the input: %s returned %s", path, res.Status)
	}

	return res.Body, nil
}

type readCloser struct {
	io.Reader
	io.Closer
}

// openEncrypted reads the header, and detects if the file is encoded as base64.
func (a *App) openEncrypted(ctx context.Context, path string) (*whisper.Header, io.ReadCloser, error) {
	input, err := a.openInput(ctx, path)
	if err != nil {
		return nil, nil, err
	}

	buffered := bufio.NewReader(input)
	src := io.Reader(buffered)

	// The error will be returned again by the next read.
	start, _ := buffered.Peek(len(whisper.MagicBase64))
	if string(start) == whisper.MagicBase64 {
		src = base64.NewDecoder(base64.StdEncoding, src)
	}

	header, err := whisper.ReadHeader(src)
	if err != nil {
		_ = input.Close()

		if !isStdin(path) {
			err = fmt.Errorf("%s: %w", path, err)
		}

		var old *whisper.OldFormatError
		if errors.As(err, &old) && !isStdin(path) {
			return nil, nil, &hintError{err, fmt.Sprintf("Try: whisper migrate %s --to KEY", path)}
		}

		return nil, nil, err
	}

	return header, readCloser{src, input}, nil
}

// writeOutput never leaves a partial file if the write function fails.
func (a *App) writeOutput(path string, perm os.FileMode, force bool, write func(dst io.Writer) error) error {
	if path == stdio {
		// The errors of small writes are found by the flush.
		out := bufio.NewWriter(a.Stdout)
		return errors.Join(write(out), out.Flush())
	}

	path = expandHome(path)

	if !force {
		if stat, err := os.Stat(path); err == nil && stat.Mode().IsRegular() {
			return &hintError{fmt.Errorf("the file already exists: %s", path), "Use --force to overwrite it."}
		}
	}

	return fileutil.WriteFile(path, perm, write)
}

func (a *App) printJSON(v any) error {
	encoder := json.NewEncoder(a.Stdout)
	encoder.SetIndent("", "  ")

	return encoder.Encode(v)
}

// printTable aligns the columns.
func (a *App) printTable(rows [][]string) error {
	widths := []int{}

	for _, row := range rows {
		for i, cell := range row {
			if i == len(widths) {
				widths = append(widths, 0)
			}

			widths[i] = max(widths[i], len([]rune(cell)))
		}
	}

	for _, row := range rows {
		line := ""
		for i, cell := range row {
			line += cell + strings.Repeat(" ", widths[i]-len([]rune(cell))+2)
		}

		_, err := fmt.Fprintln(a.Stdout, strings.TrimRight(line, " "))
		if err != nil {
			return err
		}
	}

	return nil
}
