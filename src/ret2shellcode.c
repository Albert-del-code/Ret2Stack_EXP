/* ret2shellcode：用 strncpy 把输入抄进全局 buf2，再跳过去执行。 */
#include <stdio.h>
#include <string.h>

extern char *gets(char *);   /* glibc 在 C11 之后不再声明 gets */

char buf2[100];

int main(void)
{
	char s[100];

	setvbuf(stdout, NULL, _IONBF, 0);
	printf("No system for you this time !!!\n");
	gets(s);
	strncpy(buf2, s, sizeof(buf2));
	printf("bye bye ~\n");
	return 0;
}
