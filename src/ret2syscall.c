/* ret2syscall：静态链接，.data 里有 "/bin/sh"，没有 system。 */
#include <stdio.h>

extern char *gets(char *);   /* glibc 在 C11 之后不再声明 gets */

char sh[] = "/bin/sh";

int main(void)
{
	char s[100];

	setvbuf(stdout, NULL, _IONBF, 0);
	printf("No system here, but a /bin/sh string lives in .data\n");
	gets(s);
	return 0;
}
