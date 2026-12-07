package main

import "flag"

// isFlagPassed reports whether the named flag was explicitly passed on
// the command line, as opposed to merely holding its default value.
func isFlagPassed(name string) bool {
	found := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == name {
			found = true
		}
	})
	return found
}
