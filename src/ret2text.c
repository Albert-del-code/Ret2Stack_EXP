/* ret2text：程序里有个 secure()，里面是 system("/bin/sh")，但没人调用。 */
#include <stdio.h>
#include <stdlib.h>

extern char *gets(char *);   /* glibc 在 C11 之后不再声明 gets */

void secure(void)
{
	system("/bin/sh");
}

int main(void)
{
	char s[100];

	setvbuf(stdout, NULL, _IONBF, 0);
	printf("There is a shell in the secure() function. Try to get it!\n");
	gets(s);
	printf("bye bye ~\n");
	return 0;
}
