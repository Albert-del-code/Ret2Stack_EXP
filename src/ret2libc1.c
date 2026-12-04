/* ret2libc1：有 system()，也有 "/bin/sh"，只是不在一个函数里。 */
#include <stdio.h>
#include <stdlib.h>

extern char *gets(char *);   /* glibc 在 C11 之后不再声明 gets */

const char *shell = "/bin/sh";

void secure(void)
{
	system("echo 'system() is here, but the argument is not the shell string'");
}

int main(void)
{
	char s[100];

	setvbuf(stdout, NULL, _IONBF, 0);
	printf("system() and the shell string are both here, but they are not together.\n");
	gets(s);
	return 0;
}
