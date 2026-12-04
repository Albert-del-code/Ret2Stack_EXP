/* ret2reg：进阶题，main 返回时把 gets 的结果留在 eax 里。 */
#include <stdio.h>

extern char *gets(char *);   /* glibc 在 C11 之后不再声明 gets */

int main(void)
{
	char s[100];

	setvbuf(stdout, NULL, _IONBF, 0);
	printf("gets() leaves the buffer address in eax. Can you use it?\n");
	return (int)gets(s);
}
