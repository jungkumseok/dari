package main

import (
	"os"

	"github.com/jungkumseok/dari/internal/cli"
)

func main() {
	os.Exit(cli.Execute())
}
