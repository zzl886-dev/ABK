#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/kprobes.h>
#include <linux/seq_file.h>
#include <linux/fs.h>
#include <linux/string.h>
#include <linux/proc_fs.h>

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

static int fake_proc_show(struct seq_file *m, void *v)
{
    seq_puts(m, fake_text);
    return 0;
}

static struct proc_ops fake_proc_ops;
static const struct proc_ops *orig_proc_ops;
static struct proc_dir_entry *cpuinfo_pde;

static int handler_pre(struct kprobe *p, struct pt_regs *regs)
{
    struct seq_file *m = (struct seq_file *)regs->regs[0];
    struct proc_dir_entry *pde;
    const char *name;

    if (!m)
        return 0;

    pde = (struct proc_dir_entry *)m->private;
    if (!pde)
        return 0;

    name = pde->name;
    if (!name)
        return 0;

    if (strcmp(name, "cpuinfo") == 0) {
        if (!cpuinfo_pde) {
            cpuinfo_pde = pde;
            orig_proc_ops = pde->proc_ops;
            fake_proc_ops = *orig_proc_ops;
            fake_proc_ops.proc_read = NULL;
            fake_proc_ops.proc_show = fake_proc_show;
            pde->proc_ops = &fake_proc_ops;
            pr_info("cpu_spoof: patched cpuinfo proc_ops\n");
        }
    }

    return 0;
}

static struct kprobe kp = {
    .symbol_name = "proc_single_show",
    .pre_handler = handler_pre,
};

static int __init cpu_spoof_init(void)
{
    int ret = register_kprobe(&kp);
    if (ret < 0) {
        pr_err("cpu_spoof: register_kprobe failed: %d\n", ret);
        return ret;
    }
    pr_info("cpu_spoof: kprobe proc_single_show registered\n");
    return 0;
}

static void __exit cpu_spoof_exit(void)
{
    if (cpuinfo_pde && orig_proc_ops)
        cpuinfo_pde->proc_ops = orig_proc_ops;
    unregister_kprobe(&kp);
    pr_info("cpu_spoof: unloaded\n");
}

module_init(cpu_spoof_init);
module_exit(cpu_spoof_exit);

MODULE_LICENSE("GPL");
