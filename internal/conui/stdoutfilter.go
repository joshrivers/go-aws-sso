package conui

// TODO: Check if this dependency is worth carrying
import "github.com/chzyer/readline"

type noBellStdout struct{}

func (n *noBellStdout) Write(p []byte) (int, error) {
	if len(p) == 1 && p[0] == readline.CharBell {
		return 0, nil
	}
	return readline.Stdout.Write(p)
}

// TODO: appears unused
func (n *noBellStdout) Close() error {
	return readline.Stdout.Close()
}
