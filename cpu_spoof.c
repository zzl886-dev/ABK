#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/kprobes.h>
#include <linux/seq_file.h>
#include <linux/fs.h>
#include <linux/string.h>
#include <linux/dcache.h>

static struct seq_operations fake_cpuinfo_ops;
static int fake_cpuinfo_show(struct seq_file *m, void *v)
{
    seq_puts(m,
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
        "Hardware\t: HiSilicon Kirin 9020A\n"
    );
    return 0;
}

static int handler_pre(struct kprobe *p, struct pt_regs *regs)
{
    struct seq_file *m = (struct seq_file *)regs->regs[0];
    const struct file *file;
    const char *name;

    if (!m || !m->file)
        return 0;

    file = m->file;
    name = file->f_path.dentry->d_name.name;

    pr_info("cpu_spoof: proc_single_show name=%s\n", name ? name : "(null)");

    if (!name || strcmp(name, "cpuinfo") != 0)
        return 0;

    fake_cpuinfo_ops = *m->op;
    fake_cpuinfo_ops.show = fake_cpuinfo_show;
    m->op = &fake_cpuinfo_ops;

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
    unregister_kprobe(&kp);
    pr_info("cpu_spoof: unloaded\n");
}

module_init(cpu_spoof_init);
module_exit(cpu_spoof_exit);

MODULE_LICENSE("GPL");
