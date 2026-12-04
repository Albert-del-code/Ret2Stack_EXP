/* ret2libc2：有 system()，但程序里找不到 "/bin/sh" 这个串。 */
#include <stdio.h>
#include <stdlib.h>

extern char *gets(char *);   /* glibc 在 C11 之后不再声明 gets */

char buf2[100];

void secure(void)
{
	system("echo 'system() is here, but there is no shell string'");
}

int main(void)
{
	char s[100];

	setvbuf(stdout, NULL, _IONBF, 0);
	printf("system() is here. Can you find a shell string for it?\n");
	gets(s);
	return 0;
}
