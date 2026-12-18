#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/kprobes.h>
#include <linux/seq_file.h>
#include <linux/fs.h>
#include <linux/string.h>

static const char fake_text[] =
    "Processor\t: AArch64 Processor rev 1 (aarch64)\n"
    "Features\t: fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp cpuid asimdrdm\n"
    "CPU implementer\t: 0x48\n"
    "CPU architecture: 8\n"
    "CPU variant\t: 0x0\n"
    "CPU part\t: 0xd05\n"
    "CPU revision\t: 1\n"
    "\n"
    "processor\t: 0\n"
    "BogoMIPS\t: 52.00\n"
    "CPU implementer\t: 0x48\n"
    "CPU architecture: 8\n"
    "CPU variant\t: 0x0\n"
    "CPU part\t: 0xd05\n"
    "CPU revision\t: 1\n"
    "\n"
    "processor\t: 1\n"
    "BogoMIPS\t: 52.00\n"
    "CPU implementer\t: 0x48\n"
    "CPU architecture: 8\n"
    "CPU variant\t: 0x1\n"
    "CPU part\t: 0xd46\n"
    "CPU revision\t: 1\n"
    "\n"
    "processor\t: 2\n"
    "BogoMIPS\t: 52.00\n"
    "CPU implementer\t: 0x48\n"
    "CPU architecture: 8\n"
    "CPU variant\t: 0x1\n"
    "CPU part\t: 0xd46\n"
    "CPU revision\t: 1\n"
    "\n"
    "processor\t: 3\n"
    "BogoMIPS\t: 52.00\n"
    "CPU implementer\t: 0x48\n"
    "CPU architecture: 8\n"
    "CPU variant\t: 0x1\n"
    "CPU part\t: 0xd46\n"
    "CPU revision\t: 1\n"
    "\n"
    "processor\t: 4\n"
    "BogoMIPS\t: 52.00\n"
    "CPU implementer\t: 0x48\n"
    "CPU architecture: 8\n"
    "CPU variant\t: 0x2\n"
    "CPU part\t: 0xd23\n"
    "CPU revision\t: 1\n"
    "\n"
    "processor\t: 5\n"
    "BogoMIPS\t: 52.00\n"
    "CPU implementer\t: 0x48\n"
    "CPU architecture: 8\n"
    "CPU variant\t: 0x2\n"
    "CPU part\t: 0xd23\n"
    "CPU revision\t: 1\n"
    "\n"
    "processor\t: 6\n"
    "BogoMIPS\t: 52.00\n"
    "CPU implementer\t: 0x48\n"
    "CPU architecture: 8\n"
    "CPU variant\t: 0x2\n"
    "CPU part\t: 0xd23\n"
    "CPU revision\t: 1\n"
    "\n"
    "processor\t: 7\n"
    "BogoMIPS\t: 52.00\n"
    "CPU implementer\t: 0x48\n"
    "CPU architecture: 8\n"
    "CPU variant\t: 0x2\n"
    "CPU part\t: 0xd23\n"
    "CPU revision\t: 1\n"
    "\n"
    "Hardware\t: HiSilicon Kirin 9020A\n";

static void handler_post(struct kprobe *p, struct pt_regs *regs, unsigned long flags)
{
    struct seq_file *m = (struct seq_file *)regs->regs[0];
    size_t len;

    if (!m || !m->buf || m->count == 0 || m->size == 0)
        return;

    if (strncmp(m->buf, "processor", 9) != 0)
        return;

    len = strlen(fake_text);
    if (len + 1 > m->size)
        len = m->size - 1;

    memcpy(m->buf, fake_text, len);
    m->buf[len] = 0;
    m->count = len;

    pr_info("cpu_spoof: replaced cpuinfo buffer len=%zu\n", len);
}

static struct kprobe kp = {
    .symbol_name = "seq_read",
    .post_handler = handler_post,
};

static int __init cpu_spoof_init(void)
{
    int ret = register_kprobe(&kp);
    if (ret < 0) {
        pr_err("cpu_spoof: register_kprobe failed: %d\n", ret);
        return ret;
    }
    pr_info("cpu_spoof: kprobe seq_read registered\n");
    return 0;
}

static void __exit cpu_spoof_exit(void)
{
    unregister_kprobe(&kp);
    pr_info("cpu_spoof: unloaded\n");
}

module_init(cpu_spoof_init);
module_exit(cpu_spoof_exit);

MODULE_LICENSE("GPL");
