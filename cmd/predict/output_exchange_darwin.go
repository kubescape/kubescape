package predict

import "golang.org/x/sys/unix"

func exchangePSSFiles(fd int, staged, name string) error {
	return unix.RenameatxNp(fd, staged, fd, name, unix.RENAME_SWAP)
}
