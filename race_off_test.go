//go:build !race

package core

// slowdown scales the timing limits of tests (see race_on_test.go).
const slowdown = 1
