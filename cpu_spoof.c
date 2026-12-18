#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/kprobes.h>
#include <linux/fs.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>

static int handler_pre(struct kprobe *p, struct pt_regs *regs)
{
    pr_info("cpu_spoof: HIT %s (pre)\n", p->symbol_name);
    return 0;
}

static void handler_post(struct kprobe *p, struct pt_regs *regs, unsigned long flags)
{
    pr_info("cpu_spoof: HIT %s (post)\n", p->symbol_name);
}

static struct kprobe kp1 = { .symbol_name = "cpuinfo_open" };
static struct kprobe kp2 = { .symbol_name = "seq_read" };
static struct kprobe kp3 = { .symbol_name = "proc_reg_read" };
static struct kprobe kp4 = { .symbol_name = "single_open" };
static struct kprobe kp5 = { .symbol_name = "proc_single_show" };

static struct kprobe *all_kps[] = { &kp1, &kp2, &kp3, &kp4, &kp5 };

static int __init cpu_spoof_init(void)
{
    int i;
    for (i = 0; i < ARRAY_SIZE(all_kps); i++) {
        all_kps[i]->pre_handler = handler_pre;
        all_kps[i]->post_handler = handler_post;
        if (register_kprobe(all_kps[i]) < 0)
            pr_warn("cpu_spoof: failed to register %s\n", all_kps[i]->symbol_name);
        else
            pr_info("cpu_spoof: registered %s\n", all_kps[i]->symbol_name);
    }
    return 0;
}

static void __exit cpu_spoof_exit(void)
{
    int i;
    for (i = 0; i < ARRAY_SIZE(all_kps); i++)
        unregister_kprobe(all_kps[i]);
    pr_info("cpu_spoof: unloaded\n");
}

module_init(cpu_spoof_init);
module_exit(cpu_spoof_exit);

MODULE_LICENSE("GPL");
