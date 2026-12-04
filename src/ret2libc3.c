/* ret2libc3：system 和 "/bin/sh" 都没有，只能先泄露 libc。 */
#include <stdio.h>
#include <stdlib.h>

extern char *gets(char *);   /* glibc 在 C11 之后不再声明 gets */

void secure(void)
{
	puts("no system(), no shell string, only puts() and gets()");
}

int main(void)
{
	char s[100];

	setvbuf(stdout, NULL, _IONBF, 0);
	printf("puts() is your only friend here.\n");
	gets(s);
	return 0;
}
