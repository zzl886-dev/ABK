#include <linux/module.h>
#include <linux/kernel.h>

static int __init cpu_spoof_init(void)
{
    return 0;
}

static void __exit cpu_spoof_exit(void)
{
}

module_init(cpu_spoof_init);
module_exit(cpu_spoof_exit);

MODULE_LICENSE("GPL");
