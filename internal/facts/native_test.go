package facts

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestScanLinuxKernelCopyAndIoctl(t *testing.T) {
	dir := t.TempDir()
	src := `#include <linux/fs.h>
#include <linux/uaccess.h>

static long demo_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	char buf[16];
	unsigned long len = arg;
	if (copy_from_user(buf, (void __user *)arg, len))
		return -EFAULT;
	return 0;
}
`
	if err := os.WriteFile(filepath.Join(dir, "demo.c"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	rep, err := ScanNative(context.Background(), dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if !hasNativeRule(rep, "CL040") {
		t.Fatalf("未检查长度的 copy_from_user 应命中: %+v", rep.Hits)
	}
	if !hasNativeRule(rep, "CL043") {
		t.Fatalf("缺少 capability 的 ioctl 应记为待复核: %+v", rep.Hits)
	}
}

func TestScanSafeCopyFromUser(t *testing.T) {
	dir := t.TempDir()
	src := `#include <linux/uaccess.h>
static long safe_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	char buf[16];
	if (arg > sizeof(buf))
		return -EINVAL;
	if (!capable(CAP_SYS_ADMIN))
		return -EPERM;
	if (copy_from_user(buf, (void __user *)arg, sizeof(buf)))
		return -EFAULT;
	return 0;
}
`
	if err := os.WriteFile(filepath.Join(dir, "safe.c"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	rep, err := ScanNative(context.Background(), dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if hasNativeRule(rep, "CL040") {
		t.Fatalf("sizeof 且有边界检查的 copy_from_user 不应命中: %+v", rep.Hits)
	}
	if hasNativeRule(rep, "CL043") {
		t.Fatalf("已有 capable 检查的 ioctl 不应报权限缺口: %+v", rep.Hits)
	}
}

func TestScanUserspaceAndOtherKernels(t *testing.T) {
	dir := t.TempDir()
	user := `#include <stdio.h>
#include <string.h>
void leak(char *src) {
	char buf[8];
	gets(buf);
	strcpy(buf, src);
}
`
	win := `#include <ntddk.h>
NTSTATUS Dispatch(PIRP Irp) {
	if (METHOD_NEITHER) {
		char *p = Irp->UserBuffer;
		return p[0];
	}
	return 0;
}
`
	xnu := `#include <sys/systm.h>
int fetch(user_addr_t uaddr, size_t len) {
	char buf[16];
	return copyin(uaddr, buf, len);
}
`
	if err := os.WriteFile(filepath.Join(dir, "user.c"), []byte(user), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "win.c"), []byte(win), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "xnu.c"), []byte(xnu), 0o600); err != nil {
		t.Fatal(err)
	}
	rep, err := ScanNative(context.Background(), dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range []string{"CL030", "CL031", "CL050", "CL060"} {
		if !hasNativeRule(rep, rule) {
			t.Fatalf("缺少规则 %s: %+v", rule, rep.Hits)
		}
	}
}

func TestScanLifetimeAndUncheckedCopy(t *testing.T) {
	dir := t.TempDir()
	src := `#include <linux/slab.h>
#include <linux/uaccess.h>
static long bad_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	char *buf = kmalloc(arg * 16, GFP_KERNEL);
	copy_from_user(buf, (void __user *)arg, 16);
	kfree(buf);
	buf->ready = 1;
	kfree(buf);
	return 0;
}
`
	if err := os.WriteFile(filepath.Join(dir, "life.c"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	rep, err := ScanNative(context.Background(), dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range []string{"CL044", "CL045", "CL046", "CL047"} {
		if !hasNativeRule(rep, rule) {
			t.Fatalf("缺少规则 %s: %+v", rule, rep.Hits)
		}
	}
}

func hasNativeRule(rep *NativeReport, rule string) bool {
	for _, hit := range rep.Hits {
		if hit.RuleID == rule {
			return true
		}
	}
	return false
}
