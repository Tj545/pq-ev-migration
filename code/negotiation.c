#include <stdio.h>
#include "negotiation.h"

void negotiate_algorithm(
    ADE_Result *result)
{
    printf("\nNegotiated KEM: %s\n",
           result->selected_kem);

    printf("KEM Migration Stage: %s\n",
           migration_stage_name(result->kem_stage));

    printf("\nNegotiated SIG: %s\n",
           result->selected_sig);

    printf("SIG Migration Stage: %s\n",
           migration_stage_name(result->sig_stage));
}
