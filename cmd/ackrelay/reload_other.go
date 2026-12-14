//go:build !unix

package main

import "context"

func reloadSignals(context.Context) <-chan struct{} { return nil }
