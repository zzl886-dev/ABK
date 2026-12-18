#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/kprobes.h>
#include <linux/seq_file.h>
#include <linux/fs.h>
#include <linux/string.h>

static int handler_pre(struct kprobe *p, struct pt_regs *regs)
{
    return 0;
}

static void handler_post(struct kprobe *p, struct pt_regs *regs, unsigned long flags)
{
}

static int handler_fault(struct kprobe *p, struct pt_regs *regs, int trapnr)
{
    return 0;
}

static struct kprobe kp = {
    .symbol_name = "cpuinfo_open",
    .pre_handler = handler_pre,
    .post_handler = handler_post,
    .fault_handler = handler_fault,
};

static int __init cpu_spoof_init(void)
{
    int ret;

    ret = register_kprobe(&kp);
    if (ret < 0) {
        pr_err("cpu_spoof: register_kprobe cpuinfo_open failed: %d\n", ret);
        return ret;
    }

    pr_info("cpu_spoof: kprobe cpuinfo_open registered\n");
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
