#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/kprobes.h>
#include <linux/seq_file.h>
#include <linux/proc_fs.h>
#include <linux/fs.h>
#include <linux/string.h>

typedef unsigned long (*kallsyms_lookup_name_t)(const char *name);
static kallsyms_lookup_name_t my_kallsyms_lookup_name;

struct cpuinfo_op {
    void (*show)(struct seq_file *m, void *v);
};

static struct cpuinfo_op *orig_cpuinfo_op;
static void (*orig_show)(struct seq_file *m, void *v);

static void fake_cpuinfo_show(struct seq_file *m, void *v)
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
}

static int __init cpu_spoof_init(void)
{
    struct kprobe kp = {
        .symbol_name = "kallsyms_lookup_name",
    };
    int ret;

    ret = register_kprobe(&kp);
    if (ret < 0) {
        pr_err("cpu_spoof: register_kprobe failed: %d\n", ret);
        return ret;
    }

    my_kallsyms_lookup_name = (kallsyms_lookup_name_t)kp.addr;
    unregister_kprobe(&kp);

    pr_info("cpu_spoof: kallsyms_lookup_name=%px\n", my_kallsyms_lookup_name);

    if (!my_kallsyms_lookup_name) {
        pr_err("cpu_spoof: no kallsyms_lookup_name\n");
        return -ENOENT;
    }

    orig_cpuinfo_op = (struct cpuinfo_op *)my_kallsyms_lookup_name("cpuinfo_op");
    if (!orig_cpuinfo_op) {
        pr_err("cpu_spoof: cpuinfo_op not found\n");
        return -ENOENT;
    }

    orig_show = orig_cpuinfo_op->show;
    orig_cpuinfo_op->show = fake_cpuinfo_show;

    pr_info("cpu_spoof: cpuinfo_op hooked, orig_show=%px\n", orig_show);
    return 0;
}

static void __exit cpu_spoof_exit(void)
{
    if (orig_cpuinfo_op && orig_show) {
        orig_cpuinfo_op->show = orig_show;
        pr_info("cpu_spoof: restored\n");
    }
}

module_init(cpu_spoof_init);
module_exit(cpu_spoof_exit);

MODULE_LICENSE("GPL");
