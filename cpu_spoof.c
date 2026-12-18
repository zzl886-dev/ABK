static struct seq_operations fake_cpuinfo_ops;
static void (*orig_show)(struct seq_file *, void *);

static int handler_post(struct kprobe *p, struct pt_regs *regs, unsigned long flags)
{
    struct file *file = (struct file *)regs->regs[1];
    struct seq_file *m;

    if (!file)
        return 0;

    m = file->private_data;
    if (m && m->op) {
        orig_show = m->op->show;
        fake_cpuinfo_ops = *m->op;
        fake_cpuinfo_ops.show = fake_cpuinfo_show;
        m->op = &fake_cpuinfo_ops;
    }
    return 0;
}
