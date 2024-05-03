package conui

import (
	"github.com/manifoldco/promptui"
	"go.uber.org/zap"
	"io"
)

// TODO: remove interface from implementation (put in client side)
// TODO: check if split interface is better
type Prompt interface {
	Select(label string, toSelect []string, searcher func(input string, index int) bool) (index int, value string)
	Prompt(label string, dfault string) string
}

type PromptSearcher func(input string, index int) bool

type prompter struct {
	logger *zap.SugaredLogger
	stdOut io.WriteCloser
}

func NewPrompter() *prompter {
	return &prompter{
		logger: zap.S(),
		stdOut: &noBellStdout{},
	}
}

var NoBellStdout = &noBellStdout{}

func (p prompter) Select(label string, toSelect []string, searcher func(input string, index int) bool) (int, string) {
	prompt := promptui.Select{
		Label:             label,
		Items:             toSelect,
		Size:              20,
		Searcher:          searcher,
		StartInSearchMode: true,
		Stdout:            NoBellStdout,
	}

	index, value, err := prompt.Run()
	p.check(err)
	return index, value
}

func (p prompter) Prompt(label string, dfault string) string {
	prompt := promptui.Prompt{
		Label:     label,
		Default:   dfault,
		AllowEdit: false,
	}
	val, err := prompt.Run()
	p.check(err)
	return val
}

func (p prompter) check(err error) {
	if err != nil {
		zap.S().Fatalf("Something went wrong: %q", err)
	}
}
