package output

/*
#include <errno.h>
#include <sys/acl.h>

static int remove_acl(int fd) {
	acl_t acl = acl_init(1);
	if (acl == NULL) return errno;
	int err = acl_set_fd_np(fd, acl, ACL_TYPE_EXTENDED) == 0 ? 0 : errno;
	acl_free(acl);
	if (err != 0) return err;

	acl = acl_get_fd_np(fd, ACL_TYPE_EXTENDED);
	if (acl == NULL) return errno == ENOENT ? 0 : errno;
	acl_entry_t entry;
	if (acl_get_entry(acl, ACL_FIRST_ENTRY, &entry) == 0) err = EPERM;
	acl_free(acl);
	return err;
}
*/
import "C"

import (
	"os"
	"syscall"
)

// removeACL removes the access list of an open file and checks that none
// is left.
func removeACL(f *os.File) error {
	if e := C.remove_acl(C.int(f.Fd())); e != 0 {
		return syscall.Errno(e)
	}
	return nil
}
