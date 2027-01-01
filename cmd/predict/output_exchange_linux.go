package predict

import "golang.org/x/sys/unix"

func exchangePSSFiles(fd int, staged, name string) error {
	return unix.Renameat2(fd, staged, fd, name, unix.RENAME_EXCHANGE)
}
